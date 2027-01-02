// Tests for src/derive-metadata.ts. Entry derivation is pinned against real
// committed fixtures; assertion sourcing (lat/lon, locationLabel) is unit-tested
// with synthetic active manifests fed alongside the real bytes, so those
// branches are covered before the native locationLabel signing ships.
//
// Fixtures: realreel-uploaded.jpg — a none/general photo (no GPS, no label).
// realreel-capture.mov — a real RealReel capture (HEVC/AAC, com.realreel.comment,
// no location atom) for entry shape. synthetic-container-gps.mp4 — a tiny fully
// synthetic clip with a FAKE location atom (no personal data); its only job is
// to prove the container coordinate is never read into entries.

import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { deriveMetadata, stripExifCommentPrefix, formatExifValue } from "../src/derive-metadata.js";
import type { ManifestShape } from "../src/c2pa-shape.js";

const fixtures = (name: string) => resolve(import.meta.dirname, "fixtures", name);

const photoBytes = await readFile(fixtures("realreel-uploaded.jpg"));
const videoBytes = await readFile(fixtures("realreel-capture.mov"));
const videoGpsBytes = await readFile(fixtures("synthetic-container-gps.mp4"));
// A GPS-bearing JPEG (raw Pixel capture) — the byte-probe positive case.
const photoGpsBytes = await readFile(fixtures("pixel-og.jpg"));
// Tiny synthetic JPEG whose UserComment carries the 8-byte EXIF charset prefix
// (exiftool-written, UNDEFINED type → exifr returns it as bytes, not a string).
const userCommentBytes = await readFile(fixtures("synthetic-usercomment.jpg"));

/** Any entry whose label looks like it could carry a coordinate. The whole
 *  point of the GPS-from-assertion design is that NONE survive into entries.
 *  latitude|longitude|altitude included — exifr emits those despite gps:false. */
const hasGeoEntry = (entries: Array<{ label: string }>) =>
  entries.some((e) =>
    /location|gps|coordinate|iso6709|xyz|geo|latitude|longitude|altitude/i.test(e.label),
  );

const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
const byKey = (entries: Array<{ label: string; value: string }>) =>
  new Map(entries.map((e) => [norm(e.label), e.value]));

describe("UserComment EXIF charset prefix (strip + integration)", () => {
  // exifr returns UserComment with the 8-byte charset prefix intact; its NULs
  // would otherwise trip the CONTROL_BYTES guard and drop the comment.
  const json = '{"realreel":{"version":"v0.0.1","platform":"iPhone SE (2nd generation)"}}';

  it("strips an ASCII\\0\\0\\0 prefix (iOS ImageIO / native capture)", () => {
    expect(stripExifCommentPrefix("ASCII\0\0\0" + json)).toBe(json);
  });

  it("strips UNICODE\\0, JIS, and all-NUL prefixes", () => {
    expect(stripExifCommentPrefix("UNICODE\0" + json)).toBe(json);
    expect(stripExifCommentPrefix("JIS\0\0\0\0\0" + json)).toBe(json);
    expect(stripExifCommentPrefix("\0\0\0\0\0\0\0\0" + json)).toBe(json);
  });

  it("passes a value with no recognised prefix through unchanged", () => {
    expect(stripExifCommentPrefix(json)).toBe(json);
  });

  it("leaves the stripped value free of control bytes and JSON-parseable", () => {
    const stripped = stripExifCommentPrefix("ASCII\0\0\0" + json);
    // eslint-disable-next-line no-control-regex
    expect(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(stripped)).toBe(false);
    expect(() => JSON.parse(stripped)).not.toThrow();
  });

  // Integration: exifr returns this fixture's UNDEFINED-type UserComment as
  // bytes; derivePhotoMetadata must coerce to a string, strip the prefix, and
  // emit a clean entry (the path the pure-helper tests above can't exercise).
  it("emits a clean UserComment entry end-to-end", async () => {
    const d = await deriveMetadata({ assetBytes: userCommentBytes, mimeType: "image/jpeg", active: undefined });
    expect(byKey(d.entries).get("usercomment")).toBe(
      '{"realreel":{"version":"v0.0.1","platform":"synthetic-fixture"}}',
    );
  });
});

describe("formatExifValue — guards", () => {
  it("clamps long values; drops blank, control-byte, and non-scalar", () => {
    expect(formatExifValue("x".repeat(1000))?.length).toBe(512);
    expect(formatExifValue("  ")).toBeNull();
    expect(formatExifValue("a" + String.fromCharCode(0) + "b")).toBeNull();
    expect(formatExifValue(42)).toBe("42");
    expect(formatExifValue(new Uint8Array([1, 2, 3]))).toBeNull();
  });
});

describe("bytesHadGps — the location-privacy byte probe", () => {
  it("true for a JPEG carrying GPS in its EXIF bytes", async () => {
    const d = await deriveMetadata({ assetBytes: photoGpsBytes, mimeType: "image/jpeg", active: undefined });
    expect(d.bytesHadGps).toBe(true);
  });

  it("false for a JPEG with no GPS (stripped / none-general capture)", async () => {
    const d = await deriveMetadata({ assetBytes: photoBytes, mimeType: "image/jpeg", active: undefined });
    expect(d.bytesHadGps).toBe(false);
  });

  it("true for a video with a container location atom", async () => {
    const d = await deriveMetadata({ assetBytes: videoGpsBytes, mimeType: "video/mp4", active: undefined });
    expect(d.bytesHadGps).toBe(true);
  });

  it("false for a video with no location atom", async () => {
    const d = await deriveMetadata({ assetBytes: videoBytes, mimeType: "video/quicktime", active: undefined });
    expect(d.bytesHadGps).toBe(false);
  });

  it.each([
    ["ffprobe refuses", Buffer.concat([videoGpsBytes.subarray(0, 32), Buffer.alloc(64, 0xff)])],
    ["ffprobe accepts but finds no stream in", videoGpsBytes.subarray(0, 100)],
  ])("null for a video %s", async (_, assetBytes) => {
    const d = await deriveMetadata({ assetBytes, mimeType: "video/mp4", active: undefined });
    expect(d.bytesHadGps).toBeNull();
    expect(d.metadataType).toBe("video");
  });

  it("does not surface the probed coordinate as a display entry or signed coord", async () => {
    // Presence-only: the JPEG's coords must NOT leak into entries or lat/lon.
    const d = await deriveMetadata({ assetBytes: photoGpsBytes, mimeType: "image/jpeg", active: undefined });
    expect(hasGeoEntry(d.entries)).toBe(false);
    // Explicit: exifr emits latitude/longitude despite gps:false — they must be
    // scrubbed from entries, not merely absent.
    const m = byKey(d.entries);
    expect(m.get("latitude")).toBeUndefined();
    expect(m.get("longitude")).toBeUndefined();
    expect(d.latitude).toBeNull();
    expect(d.longitude).toBeNull();
  });
});

describe("derivePhotoMetadata — real RealReel JPEG (none/general capture)", () => {
  it("derives display-keyed entries from the validated bytes", async () => {
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active: undefined,
    });
    const m = byKey(d.entries);

    // Camera identity + exposure — the headline fields the display reads.
    expect(m.get("make")).toBe("Google");
    expect(m.get("model")).toBe("Pixel 10");
    expect(m.get("fnumber")).toBe("1.7");
    expect(m.get("iso")).toBe("743"); // exifr "ISO" → display alternate of isospeedratings
    expect(m.get("datetimeoriginal")).toBe("2026:10:28 20:58:27");
    // The RealReel build breadcrumb survives as a parseable JSON comment.
    expect(m.get("usercomment")).toContain('"realreel"');

    expect(d.metadataType).toBe("exif");
  });

  it("dispatches on the verified BYTES, not a client mimeType — a lying mimeType can't flip metadataType", async () => {
    // JPEG bytes + a spoofed video mimeType → still derived as a photo (the
    // stored metadata_type is bound to the upload, not the client string).
    const photo = await deriveMetadata({ assetBytes: photoBytes, mimeType: "video/mp4", active: undefined });
    expect(photo.metadataType).toBe("exif");
    expect(photo.entries.some((e) => norm(e.label) === "make")).toBe(true);

    // MP4 bytes + a spoofed photo mimeType → still derived as a video.
    const video = await deriveMetadata({ assetBytes: videoGpsBytes, mimeType: "image/jpeg", active: undefined });
    expect(video.metadataType).toBe("video");
  });

  it("never emits a coordinate-bearing entry, and reports no location when the manifest carries none", async () => {
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active: undefined,
    });
    expect(hasGeoEntry(d.entries)).toBe(false);
    expect(d.latitude).toBeNull();
    expect(d.longitude).toBeNull();
    expect(d.location).toBeNull();
  });

  it("drops binary byte-map tags (e.g. ExifVersion) rather than emitting garbage", async () => {
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active: undefined,
    });
    // Every value is a non-empty scalar string — no "[object Object]" / control
    // bytes that postgres jsonb would reject.
    for (const e of d.entries) {
      expect(typeof e.value).toBe("string");
      expect(e.value.length).toBeGreaterThan(0);
      // eslint-disable-next-line no-control-regex
      expect(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/.test(e.value)).toBe(false);
    }
  });
});

describe("derivePhotoMetadata — lat/lon + location from the signed assertion", () => {
  // Synthetic Stage-2 active manifest: signed precise GPS in stds.exif + the
  // signed city label in org.realreel.upload. The bytes are the real (GPS-less)
  // fixture — only the assertion sourcing is under test.
  const precise: ManifestShape = {
    assertions: [
      {
        label: "stds.exif",
        data: {
          // Signed decimal degrees already carry the sign; the Ref letters are
          // cosmetic. A southern/western fixture proves we don't double-negate.
          "exif:GPSLatitude": "-34.2931",
          "exif:GPSLatitudeRef": "S",
          "exif:GPSLongitude": "-119.2974",
          "exif:GPSLongitudeRef": "W",
        },
      },
      { label: "org.realreel.upload", data: { locationLabel: "Ventura, CA" } },
    ],
  };

  it("reads signed coords directly (no Ref re-application) and the signed label", async () => {
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active: precise,
    });
    expect(d.latitude).toBeCloseTo(-34.2931, 4);
    expect(d.longitude).toBeCloseTo(-119.2974, 4);
    expect(d.location).toBe("Ventura, CA");
    // Coords come from the assertion, never as an entry.
    expect(hasGeoEntry(d.entries)).toBe(false);
  });

  it("treats a half coordinate pair (lat without lon) as absent", async () => {
    const half: ManifestShape = {
      assertions: [{ label: "stds.exif", data: { "exif:GPSLatitude": "34.0" } }],
    };
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active: half,
    });
    expect(d.latitude).toBeNull();
    expect(d.longitude).toBeNull();
  });

  it("rejects an out-of-range coordinate", async () => {
    const bad: ManifestShape = {
      assertions: [
        {
          label: "stds.exif",
          data: { "exif:GPSLatitude": "999", "exif:GPSLongitude": "10" },
        },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active: bad,
    });
    expect(d.latitude).toBeNull();
  });

  it("emits a general-location label with NO coords (general upload mode)", async () => {
    const general: ManifestShape = {
      assertions: [
        { label: "stds.exif", data: {} }, // GPS redacted
        { label: "org.realreel.upload", data: { locationLabel: "Phoenix, AZ" } },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active: general,
    });
    expect(d.latitude).toBeNull();
    expect(d.longitude).toBeNull();
    expect(d.location).toBe("Phoenix, AZ");
  });

  it("drops a control-byte-bearing label and clamps an overlong one (single-trust-boundary sanitation)", async () => {
    const withControl: ManifestShape = {
      assertions: [{ label: "org.realreel.upload", data: { locationLabel: "Phoenix\x00, AZ" } }],
    };
    const dropped = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active: withControl,
    });
    expect(dropped.location).toBeNull();

    const overlong: ManifestShape = {
      assertions: [{ label: "org.realreel.upload", data: { locationLabel: "A".repeat(500) } }],
    };
    const clamped = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active: overlong,
    });
    expect(clamped.location?.length).toBe(120);
  });
});

describe("deriveVideoMetadata — real RealReel capture (.mov)", () => {
  // Synthetic Stage-2 active manifest with signed IPTC coords + label.
  const activeVideo: ManifestShape = {
    assertions: [
      {
        label: "stds.iptc",
        data: {
          "Iptc4xmpExt:LocationCreated": [
            { "exif:GPSLatitude": "34.2931", "exif:GPSLongitude": "-119.2974" },
          ],
        },
      },
      { label: "org.realreel.upload", data: { locationLabel: "Ventura, CA" } },
    ],
  };

  it("derives the technical tail with the native extractor's labels", async () => {
    const d = await deriveMetadata({
      assetBytes: videoBytes,
      mimeType: "video/quicktime",
      active: activeVideo,
    });
    const m = byKey(d.entries);

    // Rotation-corrected display dims: the .mov is a portrait capture (90/270
    // display matrix), so coded 1920×1080 → displayed 1080×1920.
    expect(m.get("resolution")).toBe("1080 × 1920");
    expect(m.get("framerate")).toMatch(/fps$/);
    expect(m.get("videocodec")).toBe("hevc"); // display prettyCodec → "H.265"
    expect(m.get("audiocodec")).toBe("aac");
    expect(m.get("audiosamplerate")).toBe("48000 Hz");
    expect(m.get("audiochannels")).toBe("1");
    expect(m.get("colorstandard")).toBe("BT.709");
    expect(m.has("comrealreelcomment")).toBe(true);
    expect(d.metadataType).toBe("video");
  });

  it("reads lat/lon from stds.iptc and the label from upload", async () => {
    const d = await deriveMetadata({
      assetBytes: videoBytes,
      mimeType: "video/quicktime",
      active: activeVideo,
    });
    expect(d.latitude).toBeCloseTo(34.2931, 4);
    expect(d.longitude).toBeCloseTo(-119.2974, 4);
    expect(d.location).toBe("Ventura, CA");
  });

  it("reports no location when the Stage-2 manifest carries no IPTC coords / label", async () => {
    const d = await deriveMetadata({
      assetBytes: videoBytes,
      mimeType: "video/quicktime",
      active: undefined,
    });
    expect(hasGeoEntry(d.entries)).toBe(false);
    expect(d.latitude).toBeNull();
    expect(d.longitude).toBeNull();
    expect(d.location).toBeNull();
  });
});

describe("deriveVideoMetadata — container GPS atom is never read", () => {
  // synthetic-container-gps.mp4 carries a FAKE ISO-6709 `location` atom in its
  // container. The explicit-allowlist mapping never reads it, and the GPS scrub
  // is the backstop — so even with a populated container coordinate, the only
  // lat/lon that can surface is the signed stds.iptc one (here: none).
  it("never surfaces the container's coordinate — coords come only from the assertion", async () => {
    const withIptc: ManifestShape = {
      assertions: [
        {
          label: "stds.iptc",
          data: {
            "Iptc4xmpExt:LocationCreated": [
              { "exif:GPSLatitude": "40.0", "exif:GPSLongitude": "-70.0" },
            ],
          },
        },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: videoGpsBytes,
      mimeType: "video/mp4",
      active: withIptc,
    });
    // No entry leaks the container's +12.3456+098.7654/ atom...
    expect(hasGeoEntry(d.entries)).toBe(false);
    expect(d.entries.some((e) => e.value.includes("12.3456") || e.value.includes("98.7654"))).toBe(false);
    // ...and the only coords are the signed-assertion ones.
    expect(d.latitude).toBeCloseTo(40.0, 4);
    expect(d.longitude).toBeCloseTo(-70.0, 4);
  });

  it("with no assertion coords, a container GPS atom yields null lat/lon", async () => {
    const d = await deriveMetadata({
      assetBytes: videoGpsBytes,
      mimeType: "video/mp4",
      active: undefined,
    });
    expect(hasGeoEntry(d.entries)).toBe(false);
    expect(d.latitude).toBeNull();
    expect(d.longitude).toBeNull();
  });
});

describe("c2pa.metadata (C2PA 2.x) — the post-cutover assertion label", () => {
  // Mirrors what @realreel/photo-attest ≥ 0.4.0 signs: JSON-LD data with
  // @context, photo GPS as XMP GPSCoordinate strings (hemisphere folded into
  // the value — no exif:GPS*Ref fields), video GPS nested (still decimal).
  const CONTEXT = {
    exif: "http://ns.adobe.com/exif/1.0/",
    tiff: "http://ns.adobe.com/tiff/1.0/",
    Iptc4xmpExt: "http://iptc.org/std/Iptc4xmpExt/2008-02-29/",
  };

  it("photo: parses XMP GPSCoordinate strings, southern/western hemisphere", async () => {
    const active: ManifestShape = {
      assertions: [
        {
          label: "c2pa.metadata",
          data: {
            "@context": CONTEXT,
            // 34°17.586'S, 119°17.844'W
            "exif:GPSLatitude": "34,17.5860S",
            "exif:GPSLongitude": "119,17.8440W",
          },
        },
        { label: "org.realreel.upload", data: { locationLabel: "Ventura, CA" } },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active,
    });
    expect(d.latitude).toBeCloseTo(-(34 + 17.586 / 60), 5);
    expect(d.longitude).toBeCloseTo(-(119 + 17.844 / 60), 5);
    expect(d.location).toBe("Ventura, CA");
  });

  it("photo: parses the degrees,minutes,seconds GPSCoordinate variant", async () => {
    const active: ManifestShape = {
      assertions: [
        {
          label: "c2pa.metadata",
          data: {
            "@context": CONTEXT,
            "exif:GPSLatitude": "34,16,52N",
            "exif:GPSLongitude": "119,16,51W",
          },
        },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active,
    });
    expect(d.latitude).toBeCloseTo(34 + 16 / 60 + 52 / 3600, 5);
    expect(d.longitude).toBeCloseTo(-(119 + 16 / 60 + 51 / 3600), 5);
  });

  it("photo: c2pa.metadata wins over a residual legacy stds.exif", async () => {
    const active: ManifestShape = {
      assertions: [
        { label: "stds.exif", data: { "exif:GPSLatitude": "10.0", "exif:GPSLongitude": "10.0" } },
        {
          label: "c2pa.metadata",
          data: { "@context": CONTEXT, "exif:GPSLatitude": "34,0.0000N", "exif:GPSLongitude": "119,0.0000W" },
        },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active,
    });
    expect(d.latitude).toBeCloseTo(34.0, 4);
    expect(d.longitude).toBeCloseTo(-119.0, 4);
  });

  it("photo: rejects a malformed GPSCoordinate string", async () => {
    const active: ManifestShape = {
      assertions: [
        {
          label: "c2pa.metadata",
          data: { "@context": CONTEXT, "exif:GPSLatitude": "34,16.85X", "exif:GPSLongitude": "119,16.84W" },
        },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active,
    });
    expect(d.latitude).toBeNull();
    expect(d.longitude).toBeNull();
  });

  it("photo: rejects a wrong-axis hemisphere letter (fail closed, no sign flip)", async () => {
    // "W" in a latitude field must not silently parse as a negative
    // latitude — a wrong published map pin is worse than no pin.
    const active: ManifestShape = {
      assertions: [
        {
          label: "c2pa.metadata",
          data: { "@context": CONTEXT, "exif:GPSLatitude": "34,16.8500W", "exif:GPSLongitude": "119,16.8400W" },
        },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active,
    });
    expect(d.latitude).toBeNull();
    expect(d.longitude).toBeNull();
  });

  it("photo: rejects out-of-range minutes/seconds fields (fail closed)", async () => {
    // "34,99.9N" would otherwise resolve to an in-range-but-wrong 35.665.
    const active: ManifestShape = {
      assertions: [
        {
          label: "c2pa.metadata",
          data: { "@context": CONTEXT, "exif:GPSLatitude": "34,99.9000N", "exif:GPSLongitude": "119,16,75W" },
        },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: photoBytes,
      mimeType: "image/jpeg",
      active,
    });
    expect(d.latitude).toBeNull();
    expect(d.longitude).toBeNull();
  });

  it("video: reads nested LocationCreated coords from c2pa.metadata", async () => {
    const active: ManifestShape = {
      assertions: [
        {
          label: "c2pa.metadata",
          data: {
            "@context": CONTEXT,
            "Iptc4xmpExt:LocationCreated": [
              { "exif:GPSLatitude": "34.2931", "exif:GPSLongitude": "-119.2974" },
            ],
          },
        },
        { label: "org.realreel.upload", data: { locationLabel: "Ventura, CA" } },
      ],
    };
    const d = await deriveMetadata({
      assetBytes: videoBytes,
      mimeType: "video/quicktime",
      active,
    });
    expect(d.latitude).toBeCloseTo(34.2931, 4);
    expect(d.longitude).toBeCloseTo(-119.2974, 4);
    expect(d.location).toBe("Ventura, CA");
  });
});
