import { execFileSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { FastifyInstance } from "fastify";
import sharp from "sharp";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { readOriginalStore } from "@realreel/verifier/original";
import type { CopyRequest } from "../src/copy.js";
import { buildServer } from "../src/server.js";
import { signPhoto, type SignerDeps, type SignPhotoRequest } from "../src/signer.js";
import { checkOutline, signVideo } from "../src/video.js";
import { readVideoMetadata } from "../src/video-metadata.js";
import {
  CHALLENGE,
  expiringDeviceKey,
  fixture,
  makeCapture,
  makeVideoCapture,
  noDeadline,
  outlineOf,
  readStore,
  recordedTrust,
  serve,
  startTranscoder,
  startTsa,
  testConfig,
  testDeps,
  useWatermarkAssets,
  verifyUpload,
} from "./support.js";

const POST = "/storage/v1/object/public/media/user-1/1800000000000.jpg";
const APP_POST = "/storage/v1/object/public/media/user-1/1800000000002.jpg";
const VIDEO_POST = "/storage/v1/object/public/media/user-1/1800000000001.mp4";
const POSTER = "/storage/v1/object/public/media/user-1/1800000000001_thumb.jpg";
const LONG_VIDEO = "/storage/v1/object/public/media/user-1/1800000000003.mp4";
const { secret, tokenKey } = testConfig.watermark!;

let storage: { server: Server; url: string };
let tsa: { server: Server; url: string };
let transcoder: { close: () => void; url: string };
let deps: SignerDeps;
let app: FastifyInstance;
const files = new Map<string, Buffer>();
const dir = mkdtempSync(join(tmpdir(), "web-signer-copy-"));

beforeAll(async () => {
  useWatermarkAssets();
  storage = await serve((req, res) => {
    const file = files.get(req.url!);
    if (file) res.end(file);
    else res.writeHead(404).end();
  });
  [tsa, transcoder] = await Promise.all([startTsa(), startTranscoder()]);
  deps = { ...(await testDeps([tsa.url])), transcoderUrl: transcoder.url };
  const posted = await signPhoto(upload(await makeCapture(), "1800000000000.jpg"), deps);
  files.set(POST, posted.jpeg);
  files.set(APP_POST, fixture("realreel-uploaded.jpg"));
  files.set(POSTER, await sharp({ create: { width: 64, height: 64, channels: 3, background: "gray" } }).jpeg().toBuffer());
  const capture = join(dir, "capture.mov");
  writeFileSync(capture, await makeVideoCapture());
  const video = await signVideo(
    {
      original: { path: capture, mimeType: "video/quicktime", title: "original.mov" },
      outputTitle: "1800000000001.mp4",
      edits: { clip: null, rotation: 0, cover: 1 },
      location: "precise",
      challenge: CHALLENGE,
    },
    deps,
    noDeadline,
  );
  files.set(VIDEO_POST, video.mp4);
  // Two minutes at full size, so there is time to leave.
  const [second, long] = [join(dir, "second.mp4"), join(dir, "long.mp4")];
  const ffmpeg = (...args: string[]) => execFileSync("ffmpeg", ["-v", "error", ...args]);
  ffmpeg("-f", "lavfi", "-i", "color=gray:s=1920x1080:r=30", "-t", "1", "-pix_fmt", "yuv420p", second);
  ffmpeg("-stream_loop", "119", "-i", second, "-c", "copy", long);
  files.set(LONG_VIDEO, readFileSync(long));
  const config = { ...testConfig, assetStorageHostAllowlist: new Set([new URL(storage.url).host]) };
  app = buildServer(config, deps);
});
afterAll(async () => {
  // fetch opens a spare one after a cancel.
  app.server.closeAllConnections();
  await app.close();
  storage.server.close();
  tsa.server.close();
  transcoder.close();
  rmSync(dir, { recursive: true });
});

const upload = (bytes: Buffer, outputTitle: string): SignPhotoRequest => ({
  original: { bytes, title: "original.jpg" },
  outputTitle,
  edits: { rotation: 0, mirrored: false },
  location: "none",
  challenge: CHALLENGE,
});

/** As get-watermark-token seals it. */
function copyRequest(path = POST, { label = "", expiresAt = Date.now() + 60_000 } = {}): CopyRequest {
  const fields = {
    mediaId: "00000000-0000-4000-8000-000000000000",
    mediaUrl: `${storage.url}${path}`,
    username: "@river.walks",
    avatarUrl: null,
    url: "https://realreel.xyz/user/river.walks/1",
  };
  const sealed = [...Object.values(fields).map((v) => v ?? ""), expiresAt, ...(label ? [label] : [])];
  const signature = createHmac("sha256", tokenKey).update(sealed.join("|")).digest("hex");
  return { ...fields, token: [signature, expiresAt, ...(label ? [label] : [])].join(".") };
}

const ask = (payload: object, as = secret, url = "/watermark") =>
  app.inject({ method: "POST", url, payload, headers: { authorization: `Bearer ${as}` } });

it("signs a copy of a post as an edit of it, which can't be posted", async () => {
  const answer = await ask({ ...copyRequest(POST, { label: "labeled-photo" }), qrEnabled: true });
  expect(answer.statusCode).toBe(200);
  expect(answer.headers["content-type"]).toBe("image/jpeg");
  const copy = answer.rawPayload;

  const store = await readStore(copy);
  const active = store.manifests![store.active_manifest!]!;
  const actions = active.assertions!.find((a) => a.label === "c2pa.actions.v2")!.data as { actions: object[] };
  expect(actions.actions).toEqual([
    expect.objectContaining({ action: "c2pa.opened" }),
    {
      action: "c2pa.edited",
      description: "Visible RealReel watermark",
      digitalSourceType: "http://cv.iptc.org/newscodes/digitalsourcetype/algorithmicallyEnhanced",
    },
  ]);
  expect(active.ingredients).toMatchObject([{ title: "1800000000000.jpg", relationship: "parentOf" }]);
  await expect(verifyUpload(copy, "none", deps)).rejects.toThrow();
  await expect(signPhoto(upload(copy, "again.jpg"), deps)).rejects.toMatchObject({ code: "EDITED" });
});

it("records the timestamp DigiCert gave an app's post as trusted", async () => {
  const answer = await ask(copyRequest(APP_POST));
  expect(await recordedTrust(answer.rawPayload)).toEqual(["signingCredential.trusted", "timeStamp.trusted"]);
});

it("keeps a post and its copies trusted once the camera's certificate has expired", async () => {
  const { key, expiresAt } = await expiringDeviceKey(8);
  const capture = await makeCapture({ key });
  const { jpeg } = await signPhoto(upload(capture, "1800000000004.jpg"), deps);
  const path = "/storage/v1/object/public/media/user-1/1800000000004.jpg";
  files.set(path, jpeg);
  await new Promise((done) => setTimeout(done, expiresAt + 1000 - Date.now()));
  const read = async (buffer: Buffer) =>
    (await readOriginalStore({ buffer, mimeType: "image/jpeg" }, deps.trustConfig))!;
  expect((await read(capture)).validation_status!.map((s) => s.code)).toContain("signingCredential.expired");
  await verifyUpload(jpeg, "none", deps);
  const copy = (await ask(copyRequest(path))).rawPayload;
  expect((await read(copy)).validation_state).toBe("Trusted");
});

/** The lines before a streamed copy, and the copy. */
function readStream(body: Buffer): { lines: object[]; copy: Buffer } {
  const lines = [];
  let at = 0;
  for (let end = body.indexOf(10); end >= 0; end = body.indexOf(10, at)) {
    const event = JSON.parse(body.subarray(at, end).toString()) as { type: string };
    lines.push(event);
    at = end + 1;
    if (event.type === "ready") break;
  }
  return { lines, copy: body.subarray(at) };
}

it("streams progress, then the copy", async () => {
  const answer = await ask({ ...copyRequest(), progress: true });
  expect(answer.headers["content-type"]).toBe("application/vnd.realreel.watermark-stream");
  const { lines, copy } = readStream(answer.rawPayload);
  expect(lines).toEqual([
    { type: "progress", stage: "preparing" },
    { type: "ready", contentType: "image/jpeg", size: copy.length },
  ]);
});

it("signs a copy of a video with all its metadata, which can't be posted", async () => {
  const answer = await ask({ ...copyRequest(VIDEO_POST, { label: "labeled-video" }), qrEnabled: true, progress: true });
  const { lines, copy } = readStream(answer.rawPayload);
  expect(lines).toContainEqual({ type: "progress", stage: "encoding", fraction: expect.any(Number) });
  expect(lines.at(-1)).toEqual({ type: "ready", contentType: "video/mp4", size: copy.length });

  const store = await readStore(copy, "video/mp4");
  const active = store.manifests![store.active_manifest!]!;
  const actions = active.assertions!.find((a) => a.label === "c2pa.actions.v2")!.data as { actions: object[] };
  // No c2pa.edited.metadata: nothing is lost.
  expect(actions.actions).toMatchObject([
    { action: "c2pa.opened" },
    { action: "c2pa.edited", description: "Visible RealReel watermark" },
    { action: "c2pa.transcoded", parameters: { "org.realreel.format": "video/mp4" } },
  ]);
  expect(active.ingredients).toMatchObject([{ title: "1800000000001.mp4", relationship: "parentOf" }]);
  const { names, coordinates, creationTime } = await readVideoMetadata(files.get(VIDEO_POST)!);
  expect(coordinates).not.toBeNull();
  expect(await readVideoMetadata(copy)).toMatchObject({ names, coordinates, creationTime });

  await expect(verifyUpload(copy, "precise", deps, "video/mp4")).rejects.toThrow();
  expect(await checkOutline({ buffer: outlineOf(copy), mimeType: "video/mp4" }, deps.trustConfig)).toMatchObject({
    ok: false,
    reason: "EDITED",
  });
});

it("stops a video's encode when the last person waiting for it leaves", async () => {
  // This process runs the transcoder too.
  const encodes = () =>
    execFileSync("ps", ["-A", "-o", "ppid=,args="])
      .toString()
      .split("\n")
      .filter((line) => line.trim().startsWith(`${process.pid} `) && line.includes("drawn.mp4")).length;
  await app.listen({ port: 0, host: "127.0.0.1" });
  const start = async () => {
    const leave = new AbortController();
    const answer = await fetch(`${app.listeningOrigin}/watermark`, {
      method: "POST",
      headers: { authorization: `Bearer ${secret}`, "content-type": "application/json" },
      body: JSON.stringify({ ...copyRequest(LONG_VIDEO), progress: true }),
      signal: leave.signal,
    });
    const reader = answer.body!.getReader();
    const encoding = async () => {
      while (!Buffer.from((await reader.read()).value!).includes('"encoding"'));
    };
    await encoding();
    return { encoding, leave: () => leave.abort() };
  };
  const first = await start();
  const second = await start();
  expect(encodes()).toBe(1);
  first.leave();
  await second.encoding();
  await second.encoding();
  expect(encodes()).toBe(1);
  second.leave();
  await vi.waitFor(() => expect(encodes()).toBe(0), { timeout: 1000 });
});

it("makes a post's copy once, for each token that asks within its life", async () => {
  const later = { expiresAt: Date.now() + 120_000 };
  const [first, together] = await Promise.all([
    ask({ ...copyRequest(), qrEnabled: true }),
    ask({ ...copyRequest(POST, later), qrEnabled: true }),
  ]);
  const again = await ask({ ...copyRequest(POST, later), qrEnabled: true });
  // Each signature has a timestamp of its own, so a second one would differ.
  expect(together.rawPayload.equals(first.rawPayload)).toBe(true);
  expect(again.rawPayload.equals(first.rawPayload)).toBe(true);
  expect(again.headers["content-disposition"]).toBe(first.headers["content-disposition"]);
  const withoutQr = await ask(copyRequest(POST, later));
  expect(withoutQr.rawPayload.equals(first.rawPayload)).toBe(false);
});

it("returns a copy of a picture without credentials unsigned", async () => {
  const answer = await ask(copyRequest(POSTER));
  expect(answer.statusCode).toBe(200);
  await expect(readStore(answer.rawPayload)).rejects.toThrow();
});

it("refuses a request its token doesn't seal, or an old one", async () => {
  const sealed = copyRequest();
  for (const request of [
    { ...sealed, username: "@someone.else" },
    { ...sealed, url: "https://realreel.xyz/user/someone.else/1" },
    { ...sealed, token: `${sealed.token}.labeled-photo` },
    copyRequest(POST, { expiresAt: Date.now() - 1 }),
  ]) {
    expect((await ask(request)).statusCode).toBe(401);
  }
});

it("takes each caller's secret on its own routes alone", async () => {
  expect((await ask(copyRequest(), testConfig.sharedSecret)).statusCode).toBe(401);
  expect((await ask({}, secret, "/sign")).statusCode).toBe(401);
});
