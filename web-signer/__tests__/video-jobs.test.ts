import type { Server } from "node:http";
import { afterAll, beforeAll, beforeEach, expect, it } from "vitest";
import { JobQueue } from "../src/jobs.js";
import { buildServer } from "../src/server.js";
import type { SignerDeps } from "../src/signer.js";
import {
  CHALLENGE,
  makeVideoCapture,
  serve,
  startTranscoder,
  startTsa,
  testConfig,
  testDeps,
  verifyUpload,
} from "./support.js";

const ORIGINAL = "/storage/v1/object/sign/web-originals/user-1/original.mov";
const RESULT = "/storage/v1/object/upload/sign/web-originals/user-1/job.json";
const STILLS = "/storage/v1/object/upload/sign/web-originals/user-1/job.jpg";
const OUTPUT = "/storage/v1/object/upload/sign/media/user-1/1800000000000.mp4";
const COVER = "/storage/v1/object/upload/sign/media/user-1/1800000000000_thumb.jpg";

let storage: { server: Server; url: string };
let tsa: { server: Server; url: string };
let transcoder: { close: () => void; url: string };
let deps: SignerDeps;
let capture: Buffer;
/** What was stored, in order. */
let uploads: Map<string, { contentType?: string; body: Buffer }>;
/** Answers downloads of the original, for a test that needs them slow. */
let released: Promise<void> = Promise.resolve();

beforeAll(async () => {
  storage = await serve((req, res) => {
    const path = req.url!.split("?")[0]!;
    if (req.method === "GET") {
      if (path === ORIGINAL) void released.then(() => res.end(capture));
      else res.writeHead(404).end();
      return;
    }
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      uploads.set(path, { contentType: req.headers["content-type"], body: Buffer.concat(chunks) });
      res.end("{}");
    });
  });
  tsa = await startTsa();
  transcoder = await startTranscoder();
  deps = { ...(await testDeps([tsa.url])), transcoderUrl: transcoder.url };
  capture = await makeVideoCapture();
});
beforeEach(() => {
  uploads = new Map();
});
afterAll(() => {
  storage.server.close();
  tsa.server.close();
  transcoder.close();
});

const signed = (path: string) => `${storage.url}${path}?token=t`;
const signBody = (changes: object = {}) => ({
  originalUrl: signed(ORIGINAL),
  resultUrl: signed(RESULT),
  outputUrl: signed(OUTPUT),
  coverUrl: signed(COVER),
  clip: null,
  rotation: 0,
  cover: 0,
  location: "none",
  challenge: CHALLENGE,
  ...changes,
});

function start(changes: Partial<SignerDeps> = {}) {
  const jobs = new JobQueue();
  const config = {
    ...testConfig,
    assetStorageHostAllowlist: new Set([new URL(storage.url).host]),
  };
  const app = buildServer(config, { ...deps, ...changes }, jobs);
  const post = (url: string, payload: object) =>
    app.inject({
      method: "POST",
      url,
      payload,
      headers: { authorization: `Bearer ${testConfig.sharedSecret}` },
    });
  return { jobs, post };
}
const result = () => JSON.parse(uploads.get(RESULT)!.body.toString());

it("answers at once, then stores the signed video, its cover and last the result", async () => {
  const { jobs, post } = start();
  expect((await post("/sign-video", signBody())).statusCode).toBe(202);
  await jobs.idle();
  expect([...uploads].map(([path, { contentType }]) => [path, contentType])).toEqual([
    [COVER, "image/jpeg"],
    [OUTPUT, "video/mp4"],
    [RESULT, "application/json"],
  ]);
  expect(result()).toEqual({
    ok: true,
    width: 360,
    height: 640,
    duration: expect.closeTo(3, 1),
    locationLabel: null,
  });
  await verifyUpload(uploads.get(OUTPUT)!.body, "none", deps, "video/mp4");
});

it("checks a video and stores its stills", async () => {
  const { jobs, post } = start();
  const body = { originalUrl: signed(ORIGINAL), resultUrl: signed(RESULT), stillsUrl: signed(STILLS) };
  expect((await post("/check-video", body)).statusCode).toBe(202);
  await jobs.idle();
  expect([...uploads.keys()]).toEqual([STILLS, RESULT]);
  expect(result()).toEqual({
    ok: true,
    hasGps: true,
    width: 360,
    height: 640,
    duration: expect.closeTo(3, 1),
    stills: { count: 12, columns: 10, rows: 2, step: expect.closeTo(0.25, 2) },
  });
});

it("tells a refusal from a failure worth retrying, and carries on", async () => {
  const { jobs, post } = start({ transcoderUrl: "http://127.0.0.1:9" });
  await post("/sign-video", signBody({ location: "none", clip: { start: 2, end: 1 } }));
  await jobs.idle();
  expect(result()).toMatchObject({ ok: false, errorCode: "BAD_REQUEST", retryable: false });

  await post("/sign-video", signBody());
  await jobs.idle();
  expect(result()).toEqual({ ok: false, errorCode: "SIGNER_UNAVAILABLE", retryable: true });
  expect(uploads.has(OUTPUT)).toBe(false);
});

it("reports unfinished jobs when it is shut down", async () => {
  let release = () => {};
  released = new Promise((resolve) => (release = resolve));
  const second = RESULT.replace("job", "job-2");
  const { jobs, post } = start();
  await post("/sign-video", signBody());
  await post("/sign-video", signBody({ resultUrl: signed(second) }));
  await jobs.stop();
  expect([...uploads.keys()].sort()).toEqual([second, RESULT].sort());
  expect(result()).toMatchObject({ ok: false, retryable: true });
  release();
  await jobs.idle();
});

it("accepts only storage URLs of the right kind", async () => {
  const { post } = start();
  for (const changes of [
    { originalUrl: signed(ORIGINAL.replace(".mov", ".jpg")) },
    { resultUrl: signed(OUTPUT) },
    { outputUrl: signed(RESULT) },
    { coverUrl: "http://example.com/cover.jpg" },
  ]) {
    expect((await post("/sign-video", signBody(changes))).statusCode).toBe(400);
  }
});
