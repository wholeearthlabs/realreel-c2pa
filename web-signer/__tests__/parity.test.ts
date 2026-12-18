// A web upload declares what the app's native module declared for the same
// original: the actions, the dimensions and what happened to the metadata.
//
// Originals carry exact GPS, so only the Pixel pair is in the repo. To run
// more, put each in __tests__/parity-pairs/<name>/ as original.jpg and
// native.jpg (the app's upload of it), or original.mov or .mp4 and native.mp4.
// That folder is gitignored.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { LocationLevel, ManifestStoreShape } from "@realreel/c2pa-trust-core";
import { evaluateCaptureForUpload, inventoryJpegMetadata } from "@realreel/c2pa-trust-core/upload";
import piexif from "piexifjs";
import sharp from "sharp";
import { afterAll, describe, expect, it } from "vitest";
import { signGatedPhoto } from "../src/signer.js";
import { signGatedVideo } from "../src/video.js";
import { readVideoMetadata } from "../src/video-metadata.js";
import {
  CHALLENGE,
  noDeadline,
  pixelOriginal,
  readStore,
  startTranscoder,
  startTsa,
  testDeps,
} from "./support.js";

const tsa = await startTsa();
afterAll(() => tsa.server.close());

const pairsDir = fileURLToPath(new URL("parity-pairs/", import.meta.url));
const nativePixelUpload = fileURLToPath(
  new URL("../../verifier/__tests__/fixtures/pixel-og-uploaded.jpg", import.meta.url),
);
const localPairs = (existsSync(pairsDir) ? readdirSync(pairsDir) : []).filter(
  (name) => !name.startsWith("."),
);
const videoOf = (name: string) =>
  ["mov", "mp4"].map((type) => `${pairsDir}${name}/original.${type}`).find((path) => existsSync(path));
const pairs = [
  { name: "pixel", original: pixelOriginal, native: () => readFileSync(nativePixelUpload) },
  ...localPairs
    .filter((name) => !videoOf(name))
    .map((name) => ({
      name,
      original: () => readFileSync(`${pairsDir}${name}/original.jpg`),
      native: () => readFileSync(`${pairsDir}${name}/native.jpg`),
    })),
];

/** Android signs numbers as strings, "28/10" among them; iOS signs numbers. */
function asNumber(value: unknown): unknown {
  if (typeof value !== "string") return value;
  const [numerator, denominator = "1"] = value.split("/");
  const number = Number(numerator) / Number(denominator);
  return value.trim() && Number.isFinite(number) ? Number(number.toPrecision(6)) : value;
}
const normalized = (fields: Record<string, unknown>) =>
  Object.fromEntries(
    Object.entries(fields).map(([k, v]) => [k, asNumber(typeof v === "number" ? String(v) : v)]),
  );

/** What an upload's manifest says, in a form the app's and ours share. */
async function declaredIn(bytes: Buffer, mimeType: string) {
  const store = await readStore(bytes, mimeType);
  const { assertions = [] } = store.manifests![store.active_manifest!]!;
  const data = (label: string) =>
    assertions.find((a) => a.label === label)?.data as Record<string, any> | undefined;
  const { actions, allActionsIncluded } = data("c2pa.actions.v2")!;
  return {
    allActionsIncluded,
    removed: new Set<string>(
      actions.find((a: any) => a.action === "c2pa.edited.metadata")?.parameters[
        "org.realreel.removed"
      ],
    ),
    actions: actions
      .filter((a: any) => a.action !== "c2pa.edited.metadata")
      .map(({ action, reason, description, digitalSourceType, parameters }: any) => {
        const { ingredients: _, redacted, ...rest } = parameters ?? {};
        // The same assertion of the same capture.
        return { action, reason, description, digitalSourceType, redacted, ...rest };
      }),
    metadata: normalized(data("c2pa.metadata")!),
    label: data("org.realreel.upload")?.locationLabel as string | undefined,
  };
}

async function declared(jpeg: Buffer) {
  const { width, height } = await sharp(jpeg).metadata();
  const { exif } = inventoryJpegMetadata(jpeg.toString("latin1"), piexif.TAGS);
  return { ...(await declaredIn(jpeg, "image/jpeg")), width, height, exif };
}

/** Early in-app captures name an issuer that is no longer trusted. That is the
 * gate's business; what an upload of one declares is the same. */
function gateCapture(store: ManifestStoreShape) {
  for (const manifest of Object.values(store.manifests!)) {
    if (manifest.signature_info?.issuer === "RealReel") {
      manifest.signature_info.issuer = "Whole Earth Labs LLC";
      manifest.signature_info.common_name = "RealReel iOS";
    }
  }
  const capture = evaluateCaptureForUpload(store);
  if (!capture.ok) throw new Error(capture.detail);
  return capture;
}

describe.each(pairs)("$name", ({ original, native }) => {
  it("declares what the app declared", async () => {
    const bytes = original();
    const app = await declared(native());
    const location: LocationLevel = app.metadata["exif:GPSLatitude"]
      ? "precise"
      : app.label
        ? "general"
        : "none";
    const orientation = app.actions.find((a: any) => a.action === "c2pa.orientation");

    const { jpeg } = await signGatedPhoto(
      {
        original: { bytes, title: "original.jpg" },
        outputTitle: "upload.jpg",
        edits: {
          rotation: orientation?.["org.realreel.angle"] ?? 0,
          mirrored: orientation?.["org.realreel.flip"] === "horizontal",
        },
        location,
        challenge: CHALLENGE,
      },
      gateCapture(await readStore(bytes)),
      await testDeps([tsa.url]),
    );
    const web = await declared(jpeg);

    // The app keeps a gain map with the XMP that describes it. Here it is kept
    // in the ISO form, so that XMP goes and is declared removed.
    const gainMapXmp = [...web.removed].filter((entry) => !app.removed.has(entry));
    if (gainMapXmp.length > 0) {
      expect(await sharp(jpeg).metadata()).toHaveProperty("gainMap");
      expect(gainMapXmp.filter((entry) => !entry.startsWith("xmpns:"))).toEqual([]);
    }
    web.removed = new Set([...web.removed].filter((entry) => app.removed.has(entry)));
    expect(web).toEqual({ ...app, label: undefined });
  });
});

describe.each(localPairs.filter(videoOf))("%s", (name) => {
  it("declares what the app declared", async () => {
    const path = videoOf(name)!;
    const mimeType = path.endsWith(".mov") ? "video/quicktime" : "video/mp4";
    const native = `${pairsDir}${name}/native.mp4`;
    const declaredVideo = async (bytes: Buffer) => {
      const { width, height, creationTime } = await readVideoMetadata(bytes);
      const { metadata, ...rest } = await declaredIn(bytes, "video/mp4");
      const { "xmpDM:duration": duration, ...fields } = metadata;
      return { ...rest, metadata: fields, duration: duration as number, width, height, creationTime };
    };
    const app = await declaredVideo(readFileSync(native));
    const edit = (action: string) => app.actions.find((a: any) => a.action === action);
    const trim = edit("c2pa.trimmed");

    const transcoder = await startTranscoder();
    const { mp4 } = await signGatedVideo(
      {
        original: { path, mimeType, title: "original" },
        outputTitle: "upload.mp4",
        edits: {
          clip: trim && { start: trim["org.realreel.start"], end: trim["org.realreel.end"] },
          rotation: edit("c2pa.orientation")?.["org.realreel.angle"] ?? 0,
          cover: trim?.["org.realreel.start"] ?? 0,
        },
        location: app.metadata["Iptc4xmpExt:LocationCreated"]
          ? "precise"
          : app.label
            ? "general"
            : "none",
        challenge: CHALLENGE,
      },
      gateCapture(await readStore(readFileSync(path), mimeType)),
      { ...(await testDeps([tsa.url])), transcoderUrl: transcoder.url },
      noDeadline,
    ).finally(transcoder.close);
    const web = await declaredVideo(mp4);

    // The iPhone app writes the time of the upload here, and drops the capture
    // app's own tag.
    expect(web.creationTime).toBe(web.metadata["dc:date"]);
    app.removed.delete("mdta:com.realreel.comment");
    // Encoders place the cuts a frame apart.
    expect(Math.abs(web.duration - app.duration)).toBeLessThan(0.05);
    expect(web).toEqual({
      ...app,
      duration: web.duration,
      creationTime: web.creationTime,
      label: undefined,
    });
  });
});
