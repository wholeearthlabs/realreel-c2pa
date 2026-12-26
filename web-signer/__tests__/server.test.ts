import type { Server } from "node:http";
import type { FastifyInstance } from "fastify";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Config } from "../src/config.js";
import { buildServer } from "../src/server.js";
import type { SignerDeps } from "../src/signer.js";
import {
  CHALLENGE,
  makeCapture,
  makeVideoCapture,
  outlineOf,
  pixelOriginal,
  serve,
  startTsa,
  testConfig,
  testDeps,
  verifyUpload,
} from "./support.js";

const SECRET = testConfig.sharedSecret;
const ORIGINAL = "/storage/v1/object/sign/web-originals/user-1/original.jpg";
const OUTPUT = "/storage/v1/object/upload/sign/media/user-1/1800000000000.jpg";

let storage: { server: Server; url: string };
let tsa: { server: Server; url: string };
let deps: SignerDeps;
let config: Config;
let app: FastifyInstance;
let stored: Buffer;
let uploaded: { path: string; contentType?: string; body: Buffer } | null = null;

beforeAll(async () => {
  storage = await serve((req, res) => {
    const path = req.url!.split("?")[0]!;
    if (req.method === "GET") {
      if (path === ORIGINAL) res.end(stored);
      else if (path.endsWith("/moved.jpg")) res.writeHead(302, { location: ORIGINAL }).end();
      else res.writeHead(404).end();
      return;
    }
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      uploaded = { path, contentType: req.headers["content-type"], body: Buffer.concat(chunks) };
      res.end("{}");
    });
  });
  tsa = await startTsa();
  deps = await testDeps([tsa.url]);
  stored = await makeCapture();
  config = { ...testConfig, assetStorageHostAllowlist: new Set([new URL(storage.url).host]) };
  app = buildServer(config, deps);
});
afterAll(async () => {
  await app.close();
  storage.server.close();
  tsa.server.close();
});

const post = (url: string, payload: object, server = app, secret = SECRET) =>
  server.inject({ method: "POST", url, payload, headers: { authorization: `Bearer ${secret}` } });

function freeBox(size: number): Buffer {
  const box = Buffer.alloc(size);
  box.writeUInt32BE(size);
  box.write("free", 4);
  return box;
}

const signBody = (changes: object = {}) => ({
  originalUrl: `${storage.url}${ORIGINAL}?token=a`,
  outputUrl: `${storage.url}${OUTPUT}?token=b`,
  rotation: 0,
  mirrored: false,
  location: "precise",
  challenge: CHALLENGE,
  ...changes,
});

it("checks an original, then signs it into the output path", async () => {
  const check = await post("/check", { originalUrl: signBody().originalUrl });
  expect(check.json()).toEqual({ ok: true, hasGps: true, width: 1600, height: 1200 });

  const sign = await post("/sign", signBody());
  expect(sign.statusCode).toBe(200);
  expect(sign.json()).toEqual({
    outputPath: "user-1/1800000000000.jpg",
    width: 1080,
    height: 810,
    locationLabel: null,
  });
  expect(uploaded).toMatchObject({ path: OUTPUT, contentType: "image/jpeg" });
  await verifyUpload(uploaded!.body, "precise", deps);
});

it("checks a video's outline sent in the request", async () => {
  const video = outlineOf(await makeVideoCapture());
  // Larger than other requests may be.
  const outline = Buffer.concat([video, freeBox(1024 * 1024)]).toString("base64");
  const check = await post("/check-outline", { mimeType: "video/quicktime", outline });
  expect(check.json()).toMatchObject({ ok: true, hasGps: true, width: 360, height: 640 });
});

it("answers 503, not a refusal, when a camera vendor's revocation service is down", async () => {
  const { trustConfig } = deps;
  const sources = trustConfig.sources.map((source) =>
    source.revocation
      ? { ...source, revocation: { ...source.revocation, ocsp_hosts: ["http://127.0.0.1:9"] } }
      : source,
  );
  const offline = { ...deps, trustConfig: { ...trustConfig, sources }, networkRevocation: true };
  const original = stored;
  stored = pixelOriginal();
  try {
    const response = await post("/sign", signBody(), buildServer(config, offline));
    expect(response.statusCode).toBe(503);
    expect(response.json()).toMatchObject({ errorCode: "VERIFIER_UNAVAILABLE" });
  } finally {
    stored = original;
  }
});

it("writes to each bucket the deployment names", async () => {
  const outputBuckets = new Set(["media", "other"]);
  const outputUrl = signBody().outputUrl.replace("/sign/media/", "/sign/other/");
  const response = await post("/sign", signBody({ outputUrl }), buildServer({ ...config, outputBuckets }, deps));
  expect(response.statusCode).toBe(200);
});

describe("refuses", () => {
  it("a caller without the secret", async () => {
    for (const secret of ["", "wrong-secret", `${SECRET}x`]) {
      expect((await post("/sign", signBody(), app, secret)).statusCode).toBe(401);
      expect((await post("/check", {}, app, secret)).statusCode).toBe(401);
    }
  });

  it("any URL that isn't a storage object of the right kind", async () => {
    const { host } = new URL(storage.url);
    const bad = [
      "not a url",
      `http://example.com${ORIGINAL}`,
      `http://${host}@example.com${ORIGINAL}`,
      `http://user:pass@${host}${ORIGINAL}`,
      `ftp://${host}${ORIGINAL}`,
      `http://${host}${OUTPUT}`,
      `http://${host}/storage/v1/object/sign/media/user-1/original.jpg`,
      `http://${host}/storage/v1/object/sign/web-originals/../media/user-1/original.jpg`,
      `http://${host}/storage/v1/object/sign/web-originals/user-1%2Foriginal.jpg`,
    ];
    for (const originalUrl of bad) {
      const response = await post("/sign", signBody({ originalUrl }));
      expect(response.statusCode, originalUrl).toBe(400);
      expect(response.json().errorCode).toBe("BAD_REQUEST");
    }
    const swapped = await post("/sign", signBody({ outputUrl: signBody().originalUrl }));
    expect(swapped.statusCode).toBe(400);
    const outputUrl = signBody().outputUrl.replace("/sign/media/", "/sign/other/");
    expect((await post("/sign", signBody({ outputUrl }))).statusCode).toBe(400);
    const production = buildServer({ ...config, isProduction: true }, deps);
    expect((await post("/sign", signBody(), production)).statusCode).toBe(400);
  });

  it("edits outside the allowed values, without converting them", async () => {
    for (const changes of [
      { rotation: 45 },
      { rotation: "90" },
      { mirrored: "true" },
      { location: "exact" },
      { challenge: "short" },
      { extra: 1 },
    ]) {
      const response = await post("/sign", signBody(changes));
      expect(response.statusCode, JSON.stringify(changes)).toBe(400);
    }
  });

  it("a redirect, a missing original and one over the size limit", async () => {
    for (const name of ["moved", "missing"]) {
      const originalUrl = signBody().originalUrl.replace("original.jpg", `${name}.jpg`);
      const response = await post("/sign", signBody({ originalUrl }));
      expect(response.statusCode, name).toBe(502);
    }
    const small = buildServer({ ...config, maxPhotoBytes: stored.length - 1 }, deps);
    const response = await post("/sign", signBody(), small);
    expect(response.json()).toMatchObject({ errorCode: "STORAGE_FETCH_FAILED" });
  });
});
