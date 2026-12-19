import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import piexif from "piexifjs";
import { describe, expect, it } from "vitest";

import { EXIF_TAG_SUPPLEMENT, registerExifTags } from "../exif-tags.js";
import { diffRemovedMetadata, inventoryJpegMetadata } from "../metadata-inventory.js";

// A Pixel capture with real EXIF, GPS and Google XMP.
const FIXTURE = resolve(import.meta.dirname, "../../../../verifier/__tests__/fixtures/pixel-og.jpg");
const fixtureBinary = readFileSync(FIXTURE).toString("latin1");

// The upload's EXIF write path, minus the re-encode.
function exifRoundTripLoss(binary: string): string[] {
  const exifObj = piexif.load(binary);
  const out = piexif.insert(piexif.dump(exifObj), piexif.remove(binary) as string) as string;
  return diffRemovedMetadata(inventoryJpegMetadata(binary, piexif.TAGS), inventoryJpegMetadata(out, piexif.TAGS)).filter(
    (e) => !e.startsWith("xmpns:"), // piexif.remove drops the XMP packet too; not under test
  );
}

describe("registerExifTags", () => {
  it("makes the EXIF 2.31 tags a Pixel writes survive a piexifjs round-trip", () => {
    expect(exifRoundTripLoss(fixtureBinary)).toEqual([
      "exif:InteroperabilityVersion",
      "exif:OffsetTime",
      "exif:OffsetTimeDigitized",
      "exif:OffsetTimeOriginal",
    ]);
    registerExifTags(piexif.TAGS);
    expect(exifRoundTripLoss(fixtureBinary)).toEqual([]);
    // Values come through intact, not just the tag ids.
    const exifObj = piexif.load(fixtureBinary) as { Exif: Record<number, unknown>; Interop: Record<number, unknown> };
    expect(exifObj.Exif[0x9010]).toMatch(/^[+-]\d\d:\d\d$/);
    expect(exifObj.Interop[0x0002]).toBe("0100");
  });
  it("is idempotent and never overrides piexifjs's own entries", () => {
    const table = piexif.TAGS as Record<string, Record<number, { name: string; type: string }>>;
    const lensModelBefore = table.Exif[0xa434];
    registerExifTags(piexif.TAGS);
    registerExifTags(piexif.TAGS);
    expect(table.Exif[0xa434]).toBe(lensModelBefore);
    expect(table.Exif[0x9010]).toEqual({ name: "OffsetTime", type: "Ascii" });
  });
  it("registers only typed entries — the EXIF 3.0 UTF-8 tags stay name-only", () => {
    registerExifTags(piexif.TAGS);
    const table = piexif.TAGS as Record<string, Record<number, unknown>>;
    for (const [id, entry] of Object.entries(EXIF_TAG_SUPPLEMENT.Exif)) {
      expect(Number(id) in table.Exif).toBe(!!entry.type);
    }
    expect(table.Exif[0xa436]).toBeUndefined();
  });
});
