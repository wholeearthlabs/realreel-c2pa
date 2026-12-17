import type { IncomingMessage, Server, ServerResponse } from "node:http";
import http2 from "node:http2";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { loadConfig, type Config } from "../src/config.js";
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
/** Answers a read of the original, once for the download and once before the
 * video is published. Null is an original that was deleted. */
let reads: number;
let readOriginal: (read: number) => Promise<Buffer | null>;
/** Refuses uploads, as a Storage that is down. */
let storageDown: boolean;

async function answer(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const path = req.url!.split("?")[0]!;
  // Storage answers 400 and puts the real status in the body.
  const refuse = (statusCode: string) => res.writeHead(400).end(JSON.stringify({ statusCode }));
  if (req.method === "GET") {
    const bytes = path === ORIGINAL ? await readOriginal(++reads) : null;
    if (bytes) res.end(req.headers.range ? bytes.subarray(0, 1) : bytes);
    else refuse("404");
    return;
  }
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  if (storageDown) return void res.writeHead(503).end();
  if (uploads.has(path)) return void refuse("409");
  uploads.set(path, { contentType: req.headers["content-type"], body: Buffer.concat(chunks) });
  res.end("{}");
}

beforeAll(async () => {
  storage = await serve((req, res) => void answer(req, res));
  tsa = await startTsa();
  transcoder = await startTranscoder();
  deps = { ...(await testDeps([tsa.url])), transcoderUrl: transcoder.url };
  capture = await makeVideoCapture();
});
beforeEach(() => {
  uploads = new Map();
  reads = 0;
  readOriginal = async () => capture;
  storageDown = false;
});
afterEach(() => vi.unstubAllGlobals());
afterAll(() => {
  storage.server.close();
  tsa.server.close();
  transcoder.close();
});

const signed = (path: string) => `${storage.url}${path}?token=t`;
const checkBody = () => ({
  originalUrl: signed(ORIGINAL),
  resultUrl: signed(RESULT),
  stillsUrl: signed(STILLS),
});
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

const QUEUE = {
  queue: "projects/p/locations/l/queues/q",
  signerUrl: "https://video-signer.test",
  caller: "caller@p.test",
};
const ROLES = {
  both: {},
  main: { role: "main", videoQueue: QUEUE },
  video: { role: "video", sharedSecret: undefined },
} as const;

function start(role: keyof typeof ROLES, changes: Partial<SignerDeps> = {}) {
  const config: Config = {
    ...testConfig,
    ...ROLES[role],
    assetStorageHostAllowlist: new Set([new URL(storage.url).host]),
  };
  return buildServer(config, { ...deps, ...changes });
}
const asEdgeFunction = { authorization: `Bearer ${testConfig.sharedSecret}` };
const result = () => JSON.parse(uploads.get(RESULT)!.body.toString());

/** Sends a job to the video signer, as the queue does. */
function runJob(
  route: "check-video" | "sign-video",
  job: object,
  { retries = 0, secondsLeft = 60, deps: changes = {} as Partial<SignerDeps> } = {},
) {
  return start("video", changes).inject({
    method: "POST",
    url: `/jobs/${route}`,
    headers: { "x-cloudtasks-taskretrycount": String(retries) },
    payload: { ...job, deadline: Date.now() + secondsLeft * 1000 },
  });
}

it("stores the signed video, its cover and last the result, then answers", async () => {
  expect((await runJob("sign-video", signBody())).statusCode).toBe(200);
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
  expect((await runJob("check-video", checkBody())).statusCode).toBe(200);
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

it("tells a refusal from a failure worth retrying", async () => {
  await runJob("sign-video", signBody({ clip: { start: 2, end: 1 } }));
  expect(result()).toMatchObject({ ok: false, errorCode: "BAD_REQUEST", retryable: false });

  uploads.clear();
  await runJob("sign-video", signBody(), { deps: { transcoderUrl: "http://127.0.0.1:9" } });
  expect(result()).toEqual({ ok: false, errorCode: "SIGNER_UNAVAILABLE", retryable: true });
  expect(uploads.has(OUTPUT)).toBe(false);
});

it("finishes a job that stopped partway, keeping the files it had stored", async () => {
  uploads.set(COVER, { body: Buffer.from("cover") });
  uploads.set(OUTPUT, { body: Buffer.from("video") });
  expect((await runJob("sign-video", signBody(), { retries: 1 })).statusCode).toBe(200);
  expect(result()).toMatchObject({ ok: true, width: 360 });
  expect(uploads.get(OUTPUT)!.body.toString()).toBe("video");
});

it("gives up without opening the video on the third try, or past the deadline", async () => {
  for (const job of [{ retries: 2 }, { secondsLeft: 0 }]) {
    uploads.clear();
    expect((await runJob("sign-video", signBody(), job)).statusCode).toBe(200);
    expect(result()).toEqual({ ok: false, errorCode: "SIGNER_UNAVAILABLE", retryable: true });
  }
  expect(reads).toBe(0);
});

it("stops at the deadline", async () => {
  readOriginal = () => new Promise(() => {});
  await runJob("check-video", checkBody(), { secondsLeft: 0.2 });
  expect(result()).toMatchObject({ ok: false, retryable: true });

  // The transcoder takes the video and never answers.
  uploads.clear();
  readOriginal = async () => capture;
  const stuck = http2.createServer((req) => void req.resume());
  await new Promise<void>((done) => stuck.listen(0, "127.0.0.1", done));
  const transcoderUrl = `http://127.0.0.1:${(stuck.address() as AddressInfo).port}`;
  await runJob("sign-video", signBody(), { secondsLeft: 1.5, deps: { transcoderUrl } });
  stuck.close();
  expect([...uploads.keys()]).toEqual([RESULT]);
  expect(result()).toEqual({ ok: false, errorCode: "SIGNER_UNAVAILABLE", retryable: true });
});

it("publishes nothing of a video that was removed meanwhile", async () => {
  readOriginal = async (read) => (read === 1 ? capture : null);
  await runJob("sign-video", signBody());
  expect([...uploads.keys()]).toEqual([RESULT]);
  expect(result()).toMatchObject({ ok: false, errorCode: "STORAGE_FETCH_FAILED" });
});

it("has the queue repeat a job whose result can't be stored", async () => {
  storageDown = true;
  const response = await runJob("sign-video", signBody({ clip: { start: 2, end: 1 } }));
  expect(response.statusCode).toBe(502);
});

it("queues a job that the video signer can do", async () => {
  const calls: { url: string; headers: Record<string, string>; body: any }[] = [];
  let status = 200;
  const realFetch = fetch;
  vi.stubGlobal("fetch", async (url: string | URL, init: RequestInit) => {
    if (!/^http:\/\/metadata\.google|^https:\/\/cloudtasks\./.test(String(url))) return realFetch(url, init);
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    calls.push({ url: String(url), headers: init.headers as Record<string, string>, body });
    return Response.json({ access_token: "google-token" }, { status });
  });
  const post = () =>
    start("main").inject({
      method: "POST",
      url: "/sign-video",
      headers: asEdgeFunction,
      payload: signBody(),
    });

  expect((await post()).statusCode).toBe(202);
  const [metadata, added] = calls;
  expect(metadata!.headers).toEqual({ "Metadata-Flavor": "Google" });
  expect(added!.url).toBe(`https://cloudtasks.googleapis.com/v2/${QUEUE.queue}/tasks`);
  expect(added!.headers.authorization).toBe("Bearer google-token");
  const { httpRequest, dispatchDeadline } = added!.body.task;
  expect(dispatchDeadline).toBe("900s");
  expect(httpRequest).toMatchObject({
    url: "https://video-signer.test/jobs/sign-video",
    httpMethod: "POST",
    oidcToken: { serviceAccountEmail: QUEUE.caller, audience: QUEUE.signerUrl },
  });
  const job = Buffer.from(httpRequest.body, "base64").toString();
  expect(job).not.toContain(testConfig.sharedSecret);

  const { pathname } = new URL(httpRequest.url);
  const { headers } = httpRequest;
  const done = await start("video").inject({ method: "POST", url: pathname, headers, payload: job });
  expect(done.statusCode).toBe(200);
  expect(result()).toMatchObject({ ok: true });

  // The person hears at once when the job can't be added.
  status = 404;
  expect((await post()).statusCode).toBe(500);
});

it("runs jobs itself where there is no queue", async () => {
  const response = await start("both").inject({
    method: "POST",
    url: "/check-video",
    headers: asEdgeFunction,
    payload: checkBody(),
  });
  expect(response.statusCode).toBe(202);
  await vi.waitFor(() => expect(result()).toMatchObject({ ok: true }), 10_000);
});

it("serves each route in the role it belongs to", async () => {
  const status = async (role: keyof typeof ROLES, url: string, headers = {}) =>
    (await start(role).inject({ method: "POST", url, headers, payload: {} })).statusCode;
  expect(await status("video", "/jobs/sign-video")).toBe(400);
  for (const url of ["/check", "/sign", "/check-video", "/sign-video"]) {
    expect(await status("video", url), url).toBe(404);
    expect(await status("main", url), url).toBe(401);
  }
  expect(await status("main", "/jobs/sign-video", asEdgeFunction)).toBe(404);
  expect(await status("both", "/jobs/sign-video")).toBe(401);
  expect(() => loadConfig({ NODE_ENV: "production", SIGNER_ROLE: "both" })).toThrow("SIGNER_ROLE");
});

it("accepts only storage URLs of the right kind", async () => {
  for (const changes of [
    { originalUrl: signed(ORIGINAL.replace(".mov", ".jpg")) },
    { resultUrl: signed(OUTPUT) },
    { outputUrl: signed(RESULT) },
    { coverUrl: "http://example.com/cover.jpg" },
  ]) {
    const payload = signBody(changes);
    const response = await start("both").inject({
      method: "POST",
      url: "/sign-video",
      headers: asEdgeFunction,
      payload,
    });
    expect(response.statusCode).toBe(400);
  }
});
