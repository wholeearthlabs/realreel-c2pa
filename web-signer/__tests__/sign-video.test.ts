import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ManifestShape } from "@realreel/c2pa-trust-core";
import { afterAll, beforeAll, expect, it } from "vitest";
import type { SignerDeps } from "../src/signer.js";
import {
  checkOutline,
  signVideo,
  videoStills,
  type SignVideoRequest,
  type VideoFile,
} from "../src/video.js";
import { readVideoMetadata } from "../src/video-metadata.js";
import {
  CHALLENGE,
  LANDMARK_ISO6709,
  drain,
  makeVideoCapture,
  noDeadline,
  outlineOf,
  readStore,
  startTranscoder,
  startTsa,
  testDeps,
  verifyUpload,
} from "./support.js";

const dir = mkdtempSync(join(tmpdir(), "web-signer-video-"));
function save(name: string, bytes: Buffer): VideoFile {
  const path = join(dir, name);
  writeFileSync(path, bytes);
  return { path, mimeType: "video/quicktime", title: name };
}

let tsa: { server: Server; url: string };
let transcoder: { close: () => void; url: string };
let deps: SignerDeps;
let bytes: Buffer;
let capture: VideoFile;

beforeAll(async () => {
  tsa = await startTsa();
  transcoder = await startTranscoder();
  deps = { ...(await testDeps([tsa.url])), transcoderUrl: transcoder.url };
  bytes = await makeVideoCapture();
  capture = save("original.mov", bytes);
});
afterAll(() => {
  tsa.server.close();
  transcoder.close();
  rmSync(dir, { recursive: true });
});

const request = (changes: Partial<SignVideoRequest> = {}): SignVideoRequest => ({
  original: capture,
  outputTitle: "upload.mp4",
  edits: { clip: null, rotation: 0, cover: 1 },
  location: "none",
  challenge: CHALLENGE,
  ...changes,
});

async function readUpload(mp4: Buffer) {
  const store = await readStore(mp4, "video/mp4");
  return { store, upload: store.manifests![store.active_manifest!]! };
}
const assertion = (manifest: ManifestShape, label: string) =>
  manifest.assertions?.find((a) => a.label === label)?.data as Record<string, any> | undefined;
const actions = (manifest: ManifestShape): Record<string, any>[] =>
  assertion(manifest, "c2pa.actions.v2")!.actions;

it("signs a video the verifier accepts, with its location removed", async () => {
  const signed = await signVideo(request(), deps, noDeadline);
  // Already small enough, so it isn't scaled.
  expect(signed).toMatchObject({ width: 360, height: 640, locationLabel: null });
  const { cover } = await verifyUpload(signed.mp4, "none", deps, "video/mp4");
  expect(cover!.equals(signed.cover)).toBe(true);

  const { store, upload } = await readUpload(signed.mp4);
  const parent = upload.ingredients![0]!.active_manifest!;
  expect(actions(upload).slice(1)).toEqual([
    { action: "c2pa.transcoded", parameters: { "org.realreel.format": "video/mp4" } },
    {
      action: "c2pa.edited.metadata",
      parameters: {
        "org.realreel.removed": [
          "location",
          "mdta:com.apple.quicktime.camera.lens_model",
          "mdta:com.apple.quicktime.creationdate",
        ],
      },
    },
    {
      action: "c2pa.redacted",
      reason: "c2pa.PII.present",
      description: "GPS",
      parameters: { redacted: `self#jumbf=/c2pa/${parent}/c2pa.assertions/c2pa.metadata` },
    },
  ]);
  expect(assertion(store.manifests![parent]!, "c2pa.metadata")).toBeUndefined();
  expect(assertion(upload, "c2pa.metadata")).toMatchObject({
    "dc:date": "2026-12-17T16:44:58Z",
    "xmpDM:duration": signed.duration,
  });
  expect(upload).toMatchObject({ thumbnail: { format: "image/jpeg" } });
  expect(upload.signature_info!.time).toBeTruthy();
  expect(Object.keys(assertion(upload, "c2pa.time-stamp")!)).toEqual([parent]);

  const kept = await readVideoMetadata(signed.mp4);
  expect(kept).toMatchObject({
    creationTime: "2026-12-17T16:44:58Z",
    comment: '{"realreel":{"version":"0.0.0"}}',
    coordinates: null,
  });
  expect(signed.mp4.includes("40.68")).toBe(false);
});

it("keeps the location of a precise post and declares the user's edits", async () => {
  const signed = await signVideo(
    request({ location: "precise", edits: { clip: { start: 0.5, end: 2 }, rotation: 90, cover: 1 } }),
    deps,
    noDeadline,
  );
  expect(signed).toMatchObject({ width: 640, height: 360 });
  expect(signed.duration).toBeCloseTo(1.5, 1);
  await verifyUpload(signed.mp4, "precise", deps, "video/mp4");
  await expect(verifyUpload(signed.mp4, "none", deps, "video/mp4")).rejects.toMatchObject({
    code: "LOCATION_PRIVACY_VIOLATION",
  });

  const { upload } = await readUpload(signed.mp4);
  const digitalSourceType = "http://cv.iptc.org/newscodes/digitalsourcetype/humanEdits";
  expect(actions(upload).slice(1, 3)).toMatchObject([
    {
      action: "c2pa.trimmed",
      digitalSourceType,
      parameters: { "org.realreel.start": 0.5, "org.realreel.end": 2 },
    },
    { action: "c2pa.orientation", digitalSourceType, parameters: { "org.realreel.angle": 90 } },
  ]);
  expect(assertion(upload, "c2pa.metadata")).toMatchObject({
    "Iptc4xmpExt:LocationCreated": [{ "exif:GPSLatitude": 40.6892, "exif:GPSLongitude": -74.0445 }],
  });
  expect(await readVideoMetadata(signed.mp4)).toMatchObject({ locationText: LANDMARK_ISO6709 });
});

it("removes the exact location from a general post", async () => {
  const signed = await signVideo(request({ location: "general" }), deps, noDeadline);
  await verifyUpload(signed.mp4, "general", deps, "video/mp4");
  expect(signed.mp4.includes("40.68")).toBe(false);
});

const check = (video: Buffer) =>
  checkOutline({ buffer: outlineOf(video), mimeType: "video/quicktime" }, deps.trustConfig);

it("checks a video by its outline", async () => {
  const found = { hasGps: true, width: 360, height: 640, duration: expect.closeTo(3, 1) };
  expect(outlineOf(bytes).length).toBeLessThan(bytes.length / 2);
  expect(await check(bytes)).toEqual({ ok: true, ...found });
  // Timestamped later, so the capture isn't the active manifest.
  expect(await check(await drain(bytes, tsa.url, "video/quicktime"))).toEqual({ ok: true, ...found });

  const { mp4 } = await signVideo(request(), deps, noDeadline);
  expect(await check(mp4)).toMatchObject({ ok: false, reason: "EDITED" });
  const unknownCamera = { ...deps.trustConfig, signerAnchorsPem: "", tsaAnchorsPem: "" };
  expect(
    await checkOutline({ buffer: outlineOf(bytes), mimeType: "video/quicktime" }, unknownCamera),
  ).toMatchObject({ ok: false, reason: "UNTRUSTED_ISSUER" });
});

it("makes stills to trim by", async () => {
  const { sheet, stills } = await videoStills(capture, deps, noDeadline);
  expect(stills).toMatchObject({ count: 12 });
  expect(sheet.subarray(0, 2).toString("hex")).toBe("ffd8");
});

it("refuses what it can't sign faithfully", async () => {
  const altered = Buffer.from(bytes);
  altered[altered.indexOf("mdat") + 2000]! ^= 0xff;
  // The outline can't show this, so the whole file has to.
  expect(await check(altered)).toMatchObject({ ok: true });
  const bare = save("bare.mov", await makeVideoCapture({ gps: false }));
  for (const [changes, code] of [
    [{ original: save("altered.mov", altered) }, "EDITED"],
    [{ original: save("photo.mov", Buffer.from("not a video")) }, "UNSUPPORTED_MEDIA"],
    [{ original: bare, location: "general" }, "LOCATION_UNREADABLE"],
    [{ edits: { clip: { start: 2, end: 1 }, rotation: 0, cover: 0 } }, "BAD_REQUEST"],
  ] as [Partial<SignVideoRequest>, string][]) {
    await expect(signVideo(request(changes), deps, noDeadline)).rejects.toMatchObject({ code });
  }
  await expect(
    signVideo(request(), { ...deps, maxClipSeconds: 2 }, noDeadline),
  ).rejects.toMatchObject({ code: "BAD_REQUEST" });
});

it("has the verifier refuse a video whose cover was swapped", async () => {
  const { mp4, cover } = await signVideo(request(), deps, noDeadline);
  const swapped = Buffer.from(mp4);
  const at = swapped.indexOf(cover) + cover.length - 100;
  swapped[at]! ^= 1;
  await expect(verifyUpload(swapped, "none", deps, "video/mp4")).rejects.toMatchObject({
    code: expect.any(String),
  });
});
