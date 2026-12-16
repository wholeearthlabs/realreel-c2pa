// A web upload declares what the app's native module declared for the same
// original: the actions, the dimensions and what happened to the metadata.
//
// Originals carry exact GPS, so only the Pixel pair is in the repo. To run
// more, put each in __tests__/parity-pairs/<name>/ as original.jpg and
// native.jpg (the app's upload of it). That folder is gitignored.

import { existsSync, readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { LocationLevel } from "@realreel/c2pa-trust-core";
import { evaluateCaptureForUpload, inventoryJpegMetadata } from "@realreel/c2pa-trust-core/upload";
import piexif from "piexifjs";
import sharp from "sharp";
import { describe, expect, it } from "vitest";
import { signGatedPhoto } from "../src/signer.js";
import { CHALLENGE, pixelOriginal, readStore, testDeps } from "./support.js";

const pairsDir = fileURLToPath(new URL("parity-pairs/", import.meta.url));
const nativePixelUpload = fileURLToPath(
  new URL("../../verifier/__tests__/fixtures/pixel-og-uploaded.jpg", import.meta.url),
);
const pairs = [
  { name: "pixel", original: pixelOriginal, native: () => readFileSync(nativePixelUpload) },
  ...(existsSync(pairsDir) ? readdirSync(pairsDir) : [])
    .filter((name) => !name.startsWith("."))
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

async function declared(jpeg: Buffer) {
  const store = await readStore(jpeg);
  const { assertions = [] } = store.manifests![store.active_manifest!]!;
  const data = (label: string) =>
    assertions.find((a) => a.label === label)?.data as Record<string, any> | undefined;
  const { actions, allActionsIncluded } = data("c2pa.actions.v2")!;
  const { width, height } = await sharp(jpeg).metadata();
  return {
    width,
    height,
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
    exif: inventoryJpegMetadata(jpeg.toString("latin1"), piexif.TAGS).exif,
    label: data("org.realreel.upload")?.locationLabel as string | undefined,
  };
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

    // Early in-app captures name an issuer that is no longer trusted. That is
    // the gate's business; what an upload of one declares is the same.
    const store = await readStore(bytes);
    for (const manifest of Object.values(store.manifests!)) {
      if (manifest.signature_info?.issuer === "RealReel") {
        manifest.signature_info.issuer = "Whole Earth Labs LLC";
        manifest.signature_info.common_name = "RealReel iOS";
      }
    }
    const capture = evaluateCaptureForUpload(store);
    if (!capture.ok) throw new Error(capture.detail);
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
      capture,
      await testDeps([undefined]),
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
