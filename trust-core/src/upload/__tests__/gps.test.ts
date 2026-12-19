import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import piexif from "piexifjs";
import { describe, expect, it } from "vitest";

import {
  applyLocationOption,
  extractAssertionCoordinates,
  extractContainerCoordinates,
  extractGpsCoordinates,
  hasGpsInExif,
  parentAssertionsCarryGps,
  selectLocationLabelCoordinates,
  selectRedactParentAssertionLabels,
  selectVideoLocation,
} from "../gps.js";

// A Pixel capture with real EXIF, GPS and Google XMP.
const FIXTURE = resolve(import.meta.dirname, "../../../../verifier/__tests__/fixtures/pixel-og.jpg");
const fixtureBinary = readFileSync(FIXTURE).toString("latin1");

function loadFixtureExif() {
  return piexif.load(fixtureBinary) as ReturnType<typeof piexif.load>;
}

describe("pixel-og.jpg fixture sanity", () => {
  it("carries GPS", () => {
    expect(hasGpsInExif(loadFixtureExif())).toBe(true);
  });
});

describe("applyLocationOption", () => {
  describe('option = "none"', () => {
    it("strips the GPS IFD", () => {
      const exif = loadFixtureExif();
      applyLocationOption(exif, "none");
      expect(hasGpsInExif(exif)).toBe(false);
      expect(extractGpsCoordinates(exif)).toBeNull();
      expect(exif.GPS).toBeUndefined();
    });

    it("does not nuke sibling IFDs (Exif, 0th)", () => {
      const exif = loadFixtureExif();
      const exifIfdBefore = JSON.stringify(exif.Exif);
      const zerothBefore = JSON.stringify(exif["0th"]);
      applyLocationOption(exif, "none");
      expect(JSON.stringify(exif.Exif)).toBe(exifIfdBefore);
      expect(JSON.stringify(exif["0th"])).toBe(zerothBefore);
    });

    it("survives a dump → insert → reload round-trip", () => {
      const exif = loadFixtureExif();
      applyLocationOption(exif, "none");
      const exifBytes = piexif.dump(exif);
      const reinjected = piexif.insert(exifBytes, fixtureBinary);
      const reloaded = piexif.load(reinjected);
      expect(hasGpsInExif(reloaded)).toBe(false);
      expect(extractGpsCoordinates(reloaded)).toBeNull();
    });
  });

  describe('option = "general"', () => {
    it("strips GPS without writing any location into UserComment", () => {
      // The coarse label is signed into org.realreel.upload, not the EXIF —
      // "general" only strips GPS, identical to "none".
      const exif = loadFixtureExif();
      applyLocationOption(exif, "general");
      expect(hasGpsInExif(exif)).toBe(false);
      expect(exif.GPS).toBeUndefined();
    });

    it("preserves an existing capture breadcrumb in UserComment", () => {
      const exif = loadFixtureExif();
      if (!exif.Exif) exif.Exif = {};
      exif.Exif[piexif.ExifIFD.UserComment] = JSON.stringify({
        realreel: { version: "v1", platform: "Pixel 10" },
      });
      applyLocationOption(exif, "general");
      const parsed = JSON.parse(exif.Exif[piexif.ExifIFD.UserComment] as string);
      expect(parsed.realreel.platform).toBe("Pixel 10");
      expect(parsed.realreel.location).toBeUndefined();
    });
  });

  describe('option = "precise"', () => {
    it("leaves the EXIF object completely unchanged", () => {
      const exif = loadFixtureExif();
      const before = JSON.stringify(exif);
      applyLocationOption(exif, "precise");
      expect(JSON.stringify(exif)).toBe(before);
      expect(hasGpsInExif(exif)).toBe(true);
    });
  });
});

describe("selectRedactParentAssertionLabels", () => {
  const LABELS_WITH_METADATA: ReadonlySet<string> = new Set(["c2pa.metadata", "c2pa.actions.v2"]);
  const LABELS_WITH_EXIF: ReadonlySet<string> = new Set(["stds.exif", "c2pa.actions.v2"]);
  const LABELS_WITH_IPTC: ReadonlySet<string> = new Set(["stds.iptc", "c2pa.actions.v2"]);
  const LABELS_WITH_BOTH: ReadonlySet<string> = new Set(["c2pa.metadata", "stds.exif"]);
  const LABELS_WITH_ALL_THREE: ReadonlySet<string> = new Set([
    "c2pa.metadata",
    "stds.exif",
    "stds.iptc",
  ]);
  const LABELS_WITHOUT_METADATA: ReadonlySet<string> = new Set(["c2pa.actions.v2"]);

  describe('option = "precise"', () => {
    it("never redacts, even when parent has GPS and a metadata label", () => {
      expect(
        selectRedactParentAssertionLabels("precise", true, LABELS_WITH_METADATA),
      ).toEqual([]);
    });
  });

  describe('option = "none"', () => {
    it("targets c2pa.metadata on a post-cutover parent", () => {
      expect(
        selectRedactParentAssertionLabels("none", true, LABELS_WITH_METADATA),
      ).toEqual(["c2pa.metadata"]);
    });

    it("targets every repeat of a label", () => {
      const labels = new Set(["c2pa.metadata", "c2pa.actions.v2", "c2pa.metadata__1"]);
      expect(selectRedactParentAssertionLabels("none", true, labels)).toEqual([
        "c2pa.metadata",
        "c2pa.metadata__1",
      ]);
    });

    it("falls back to legacy stds.exif on a pre-cutover photo parent", () => {
      expect(
        selectRedactParentAssertionLabels("none", true, LABELS_WITH_EXIF),
      ).toEqual(["stds.exif"]);
    });

    it("falls back to legacy stds.iptc on a pre-cutover video parent", () => {
      expect(
        selectRedactParentAssertionLabels("none", true, LABELS_WITH_IPTC),
      ).toEqual(["stds.iptc"]);
    });

    it("redacts BOTH labels on a dual-writing parent (mid-transition camera)", () => {
      // Redacting only the preferred label would leave the other one's
      // GPS in the publicly served manifest store — every present
      // candidate gets its own c2pa.redacted action.
      expect(
        selectRedactParentAssertionLabels("none", true, LABELS_WITH_BOTH),
      ).toEqual(["c2pa.metadata", "stds.exif"]);
    });

    it("targets an observed legacy label regardless of media kind", () => {
      // LocationCreated is standard IPTC photo metadata, so a photo can carry
      // stds.iptc too.
      expect(
        selectRedactParentAssertionLabels("none", true, LABELS_WITH_IPTC),
      ).toEqual(["stds.iptc"]);
      expect(
        selectRedactParentAssertionLabels("none", true, LABELS_WITH_ALL_THREE),
      ).toEqual(["c2pa.metadata", "stds.exif", "stds.iptc"]);
    });

    it("skips redact when the parent assertion has no GPS (nothing to scrub)", () => {
      // Preserves non-PII EXIF (Make, Model, DateTimeOriginal) on
      // parents whose signed metadata assertion carries no GPS.
      expect(
        selectRedactParentAssertionLabels("none", false, LABELS_WITH_METADATA),
      ).toEqual([]);
    });

    it("redacts when the parent assertion GPS state is unknown (null)", () => {
      // Unknown must not fail open: the redact proceeds, bounded by the
      // observed-labels intersection so it can't target an absent label.
      expect(
        selectRedactParentAssertionLabels("none", null, LABELS_WITH_METADATA),
      ).toEqual(["c2pa.metadata"]);
    });

    it("skips redact when parent lacks any candidate label (Pixel parent path)", () => {
      // c2pa-rs throws when asked to redact an absent label.
      expect(
        selectRedactParentAssertionLabels("none", true, LABELS_WITHOUT_METADATA),
      ).toEqual([]);
    });

    it("skips redact when parentAssertionLabels is null (gate hasn't run)", () => {
      // Safe-default: if the client gate hasn't surfaced the parent's
      // assertion labels yet, don't speculatively redact.
      expect(selectRedactParentAssertionLabels("none", true, null)).toEqual([]);
    });
  });

  describe('option = "general"', () => {
    it("emits redact under the same conditions as none", () => {
      expect(
        selectRedactParentAssertionLabels("general", true, LABELS_WITH_METADATA),
      ).toEqual(["c2pa.metadata"]);
    });

    it("still skips when no candidate label is present", () => {
      expect(
        selectRedactParentAssertionLabels("general", true, LABELS_WITHOUT_METADATA),
      ).toEqual([]);
    });
  });
});

describe("parentAssertionsCarryGps", () => {
  it("detects flat XMP GPS strings on a post-cutover photo parent (c2pa.metadata)", () => {
    expect(
      parentAssertionsCarryGps([
        {
          label: "c2pa.metadata",
          data: {
            "exif:GPSLatitude": "40,41.3520N",
            "exif:GPSLongitude": "74,2.6700W",
          },
        },
      ]),
    ).toBe(true);
  });

  it("detects signed decimals on a legacy photo parent (stds.exif)", () => {
    expect(
      parentAssertionsCarryGps([
        {
          label: "stds.exif",
          data: { "exif:GPSLatitude": 40.6892, "exif:GPSLongitude": -74.0445 },
        },
      ]),
    ).toBe(true);
  });

  it("detects nested LocationCreated GPS on a video parent (c2pa.metadata and stds.iptc)", () => {
    const data = {
      "Iptc4xmpExt:LocationCreated": [
        { "exif:GPSLatitude": 40.6892, "exif:GPSLongitude": -74.0445 },
      ],
    };
    expect(parentAssertionsCarryGps([{ label: "c2pa.metadata", data }])).toBe(true);
    expect(parentAssertionsCarryGps([{ label: "stds.iptc", data }])).toBe(true);
  });

  it("treats altitude alone as GPS (photo-attest can emit it without lat/lon)", () => {
    expect(
      parentAssertionsCarryGps([
        { label: "c2pa.metadata", data: { "exif:GPSAltitude": 12.5 } },
      ]),
    ).toBe(true);
  });

  it("fails closed on an unparseable GPS value", () => {
    // A value we can't parse still doesn't belong in a published manifest
    // store — presence, not parseability, is the trigger.
    expect(
      parentAssertionsCarryGps([
        { label: "c2pa.metadata", data: { "exif:GPSLatitude": "garbage" } },
      ]),
    ).toBe(true);
  });

  it("returns false for a metadata assertion without GPS fields", () => {
    expect(
      parentAssertionsCarryGps([
        {
          label: "c2pa.metadata",
          data: {
            "tiff:Make": "RealReel",
            "exif:DateTimeOriginal": "2026:08:07 10:00:00",
          },
        },
      ]),
    ).toBe(false);
  });

  it("ignores GPS-shaped fields on non-metadata assertion labels", () => {
    // Redacting the metadata labels wouldn't remove data living elsewhere,
    // so other labels must not trigger a redact that can't help.
    expect(
      parentAssertionsCarryGps([
        { label: "org.realreel.capture", data: { "exif:GPSLatitude": "40,41N" } },
      ]),
    ).toBe(false);
  });

  it("returns false on empty / missing shapes", () => {
    expect(parentAssertionsCarryGps(undefined)).toBe(false);
    expect(parentAssertionsCarryGps([])).toBe(false);
    expect(parentAssertionsCarryGps([{ label: "c2pa.metadata" }])).toBe(false);
    expect(
      parentAssertionsCarryGps([
        { label: "c2pa.metadata", data: { "Iptc4xmpExt:LocationCreated": [] } },
      ]),
    ).toBe(false);
    expect(
      parentAssertionsCarryGps([
        { label: "c2pa.metadata", data: { "exif:GPSLatitude": "" } },
      ]),
    ).toBe(false);
  });
});

describe("extractGpsCoordinates — branch coverage", () => {
  // pixel-og.jpg only exercises N/W. Hand-built objects cover the
  // missing branches (absent IFD, missing lat or lon, S/E hemispheres).
  it("returns null when the GPS IFD is absent", () => {
    expect(extractGpsCoordinates({})).toBeNull();
  });

  it("returns null when latitude data is missing", () => {
    const exif = {
      GPS: {
        [piexif.GPSIFD.GPSLongitude]: [
          [74, 1],
          [2, 1],
          [4020, 100],
        ],
        [piexif.GPSIFD.GPSLongitudeRef]: "W",
      },
    };
    expect(extractGpsCoordinates(exif)).toBeNull();
  });

  it("returns null when longitude data is missing", () => {
    const exif = {
      GPS: {
        [piexif.GPSIFD.GPSLatitude]: [
          [40, 1],
          [41, 1],
          [2112, 100],
        ],
        [piexif.GPSIFD.GPSLatitudeRef]: "N",
      },
    };
    expect(extractGpsCoordinates(exif)).toBeNull();
  });

  it("negates latitude when latRef = S and leaves longitude positive when lonRef = E", () => {
    const exif = {
      GPS: {
        [piexif.GPSIFD.GPSLatitude]: [
          [40, 1],
          [41, 1],
          [2112, 100],
        ],
        [piexif.GPSIFD.GPSLatitudeRef]: "S",
        [piexif.GPSIFD.GPSLongitude]: [
          [74, 1],
          [2, 1],
          [4020, 100],
        ],
        [piexif.GPSIFD.GPSLongitudeRef]: "E",
      },
    };
    const coords = extractGpsCoordinates(exif);
    expect(coords).not.toBeNull();
    expect(coords!.latitude).toBeCloseTo(-40.6892, 2);
    expect(coords!.longitude).toBeCloseTo(74.0445, 2);
  });
});

describe("selectLocationLabelCoordinates", () => {
  const COORDS = { latitude: 40.6892, longitude: -74.0445 };

  describe("capture carries no coordinates", () => {
    it('returns null for "general"', () => {
      expect(selectLocationLabelCoordinates("general", null)).toBeNull();
    });

    it('returns null for "precise"', () => {
      expect(selectLocationLabelCoordinates("precise", null)).toBeNull();
    });

    it('returns null for "none"', () => {
      expect(selectLocationLabelCoordinates("none", null)).toBeNull();
    });
  });

  describe("capture carries coordinates", () => {
    it('returns null for "none" — user opted out', () => {
      expect(selectLocationLabelCoordinates("none", COORDS)).toBeNull();
    });

    it('returns the capture\'s own coordinates for "general"', () => {
      expect(selectLocationLabelCoordinates("general", COORDS)).toEqual(COORDS);
    });

    it('returns the capture\'s own coordinates for "precise"', () => {
      expect(selectLocationLabelCoordinates("precise", COORDS)).toEqual(COORDS);
    });
  });
});

describe("extractAssertionCoordinates", () => {
  // A video's location fallback when its container carries no GPS: the
  // coordinates the capture signed into its metadata assertion.
  const metadata = (data: Record<string, unknown>) => [{ label: "c2pa.metadata", data }];

  it("reads flat decimal strings (Proofmode's video and photo shape)", () => {
    expect(
      extractAssertionCoordinates(
        metadata({ "exif:GPSLatitude": "40.6892494", "exif:GPSLongitude": "-74.0445004" }),
      ),
    ).toEqual({ latitude: 40.6892494, longitude: -74.0445004 });
  });

  it("reads the video shape nested in Iptc4xmpExt:LocationCreated", () => {
    expect(
      extractAssertionCoordinates(
        metadata({
          "Iptc4xmpExt:LocationCreated": [{ "exif:GPSLatitude": 40.68, "exif:GPSLongitude": -74.04 }],
        }),
      ),
    ).toEqual({ latitude: 40.68, longitude: -74.04 });
  });

  it("reads XMP GPSCoordinate strings, the hemisphere letter carrying direction", () => {
    const coords = extractAssertionCoordinates(
      metadata({ "exif:GPSLatitude": "40,41.3520N", "exif:GPSLongitude": "74,2,40.2W" }),
    );
    expect(coords!.latitude).toBeCloseTo(40.689209, 4);
    expect(coords!.longitude).toBeCloseTo(-74.04450, 4);
  });

  it("honours a hemisphere Ref only when it agrees with the sign", () => {
    const withRefs = (lat: unknown, latRef: unknown, lon: unknown, lonRef: unknown) =>
      extractAssertionCoordinates(
        metadata({
          "exif:GPSLatitude": lat,
          "exif:GPSLatitudeRef": latRef,
          "exif:GPSLongitude": lon,
          "exif:GPSLongitudeRef": lonRef,
        }),
      );
    expect(withRefs("-33.86", "S", "151.2", "E")).toEqual({ latitude: -33.86, longitude: 151.2 });
    // Unsigned decimals beside an S/W Ref would read as the wrong hemisphere.
    expect(withRefs("33.86", "S", "151.2", "E")).toBeNull();
    expect(withRefs("40.69", "N", "74.05", "W")).toBeNull();
    // A Ref that isn't this axis's letter.
    expect(withRefs("40.69", "E", "-74.05", "W")).toBeNull();
  });

  it("falls back to the legacy labels, preferring c2pa.metadata", () => {
    const legacy = { label: "stds.exif", data: { "exif:GPSLatitude": 10, "exif:GPSLongitude": 20 } };
    expect(extractAssertionCoordinates([legacy])).toEqual({ latitude: 10, longitude: 20 });
    expect(
      extractAssertionCoordinates([legacy, ...metadata({ "exif:GPSLatitude": 1, "exif:GPSLongitude": 2 })]),
    ).toEqual({ latitude: 1, longitude: 2 });
  });

  it("fails closed on anything that isn't a place", () => {
    const none = (data: Record<string, unknown>) => extractAssertionCoordinates(metadata(data));
    // Half a pair.
    expect(none({ "exif:GPSLatitude": "40.69" })).toBeNull();
    // Out of range, non-numeric, empty.
    expect(none({ "exif:GPSLatitude": "91", "exif:GPSLongitude": "0" })).toBeNull();
    expect(none({ "exif:GPSLatitude": "40.0abc", "exif:GPSLongitude": "-74" })).toBeNull();
    expect(none({ "exif:GPSLatitude": "", "exif:GPSLongitude": "-74" })).toBeNull();
    // Blank is absent, not 0 (Null Island); hex and exponent text isn't a decimal.
    expect(none({ "exif:GPSLatitude": "  ", "exif:GPSLongitude": "  " })).toBeNull();
    expect(none({ "exif:GPSLatitude": "0x28", "exif:GPSLongitude": "-74" })).toBeNull();
    expect(none({ "exif:GPSLatitude": "4.0e1", "exif:GPSLongitude": "-74" })).toBeNull();
    // A longitude hemisphere in the latitude field, and minutes past 60.
    expect(none({ "exif:GPSLatitude": "40,41.35W", "exif:GPSLongitude": "74,2.67W" })).toBeNull();
    expect(none({ "exif:GPSLatitude": "40,99.9N", "exif:GPSLongitude": "74,2.67W" })).toBeNull();
    // GPS under a label that can't carry a capture's location.
    expect(
      extractAssertionCoordinates([
        { label: "proofmode.metadata", data: { "exif:GPSLatitude": 1, "exif:GPSLongitude": 2 } },
      ]),
    ).toBeNull();
    expect(extractAssertionCoordinates(undefined)).toBeNull();
  });
});

describe("selectVideoLocation", () => {
  // The video upload's location plan. The invariant: the published bytes keep
  // GPS only when a precise upload's coordinates came from the container, so
  // the file never carries coordinates no signed assertion does.
  const CONTAINER = { latitude: 40.68, longitude: -74.04 };
  const SIGNED = { latitude: 40.69, longitude: -74.05 };

  it("precise with container GPS keeps the bytes and signs those same coordinates", () => {
    expect(selectVideoLocation("precise", CONTAINER, SIGNED)).toEqual({
      captureCoords: CONTAINER,
      signedGps: CONTAINER,
      stripGPS: false,
    });
  });

  it("precise from the signed-metadata fallback strips the bytes and signs the fallback", () => {
    expect(selectVideoLocation("precise", null, SIGNED)).toEqual({
      captureCoords: SIGNED,
      signedGps: SIGNED,
      stripGPS: true,
    });
  });

  it("general and none always strip and sign no GPS (the label still derives from general)", () => {
    for (const option of ["general", "none"] as const) {
      expect(selectVideoLocation(option, CONTAINER, SIGNED)).toEqual({
        captureCoords: CONTAINER,
        signedGps: null,
        stripGPS: true,
      });
      expect(selectVideoLocation(option, null, SIGNED).stripGPS).toBe(true);
    }
  });

  it("no coordinates anywhere: strip, sign nothing", () => {
    expect(selectVideoLocation("precise", null, null)).toEqual({
      captureCoords: null,
      signedGps: null,
      stripGPS: true,
    });
  });
});

describe("extractContainerCoordinates", () => {
  it("returns the pair when both coordinates are present", () => {
    expect(
      extractContainerCoordinates({ latitude: 40.6892, longitude: -74.0445 }),
    ).toEqual({ latitude: 40.6892, longitude: -74.0445 });
  });

  it("keeps a legitimate zero coordinate (equator / prime meridian)", () => {
    // The falsy-zero trap: 0 is Null Island, not "absent".
    expect(extractContainerCoordinates({ latitude: 0, longitude: 0 })).toEqual({
      latitude: 0,
      longitude: 0,
    });
  });

  it("returns null for a missing metadata result", () => {
    expect(extractContainerCoordinates(null)).toBeNull();
    expect(extractContainerCoordinates(undefined)).toBeNull();
  });

  it("returns null for a half pair — both or neither", () => {
    expect(extractContainerCoordinates({ latitude: 40.6892 })).toBeNull();
    expect(extractContainerCoordinates({ longitude: -74.0445 })).toBeNull();
    expect(extractContainerCoordinates({})).toBeNull();
  });

  it("rejects a pair that is not a real place", () => {
    expect(
      extractContainerCoordinates({ latitude: NaN, longitude: 0 }),
    ).toBeNull();
    expect(
      extractContainerCoordinates({ latitude: 0, longitude: Infinity }),
    ).toBeNull();
    expect(
      extractContainerCoordinates({ latitude: 2026, longitude: -74.0445 }),
    ).toBeNull();
    expect(
      extractContainerCoordinates({ latitude: 40.6892, longitude: -181 }),
    ).toBeNull();
  });
});

describe("extractGpsCoordinates — implausible EXIF fails closed", () => {
  it("returns null for a zero-denominator rational", () => {
    expect(
      extractGpsCoordinates({
        GPS: {
          [piexif.GPSIFD.GPSLatitudeRef]: "N",
          [piexif.GPSIFD.GPSLatitude]: [[40, 0], [41, 1], [21, 1]],
          [piexif.GPSIFD.GPSLongitudeRef]: "W",
          [piexif.GPSIFD.GPSLongitude]: [[74, 1], [2, 1], [40, 1]],
        },
      }),
    ).toBeNull();
  });

  it("returns null for a DMS array shorter than three components", () => {
    expect(
      extractGpsCoordinates({
        GPS: {
          [piexif.GPSIFD.GPSLatitudeRef]: "N",
          [piexif.GPSIFD.GPSLatitude]: [[40, 1], [41, 1]],
          [piexif.GPSIFD.GPSLongitudeRef]: "W",
          [piexif.GPSIFD.GPSLongitude]: [[74, 1], [2, 1], [40, 1]],
        },
      }),
    ).toBeNull();
  });

  it("returns null for an out-of-range latitude", () => {
    expect(
      extractGpsCoordinates({
        GPS: {
          [piexif.GPSIFD.GPSLatitudeRef]: "N",
          [piexif.GPSIFD.GPSLatitude]: [[191, 1], [0, 1], [0, 1]],
          [piexif.GPSIFD.GPSLongitudeRef]: "W",
          [piexif.GPSIFD.GPSLongitude]: [[74, 1], [2, 1], [40, 1]],
        },
      }),
    ).toBeNull();
  });
});
