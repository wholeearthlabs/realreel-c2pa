import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import piexif from "piexifjs";
import { describe, expect, it } from "vitest";

import { diffRemovedMetadata, inventoryJpegMetadata } from "../metadata-inventory.js";

// A Pixel capture with real EXIF, GPS and Google XMP.
const FIXTURE = resolve(import.meta.dirname, "../../../../verifier/__tests__/fixtures/pixel-og.jpg");
const fixtureBinary = readFileSync(FIXTURE).toString("latin1");
const inventory = (binary: string) => inventoryJpegMetadata(binary, piexif.TAGS);

const u16 = (v: number) => [(v >> 8) & 0xff, v & 0xff]; // big-endian ("MM")
const u32 = (v: number) => [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff];
const ascii = (s: string) => [...s].map((c) => c.charCodeAt(0));

/** SOI + the given APP1 payloads (each becomes one 0xFFE1 segment) + EOI. */
function jpegWithApp1(payloads: number[][]): string {
  const bytes: number[] = [0xff, 0xd8];
  for (const payload of payloads) bytes.push(0xff, 0xe1, ...u16(payload.length + 2), ...payload);
  bytes.push(0xff, 0xd9);
  return String.fromCharCode(...bytes);
}

/** A TIFF structure: IFD0 with the given (tag, SHORT value) entries, then an
 *  optional IFD1 with its own entries. */
function tiffWithIfds(ifd0: [tag: number, value: number][], ifd1: [tag: number, value: number][] = []): number[] {
  const ifd = (entries: [number, number][], next: number) => [
    ...u16(entries.length),
    ...entries.flatMap(([tag, value]) => [...u16(tag), ...u16(3 /* SHORT */), ...u32(1), ...u16(value), 0, 0]),
    ...u32(next),
  ];
  const ifd0Bytes = ifd(ifd0, ifd1.length ? 8 + 2 + ifd0.length * 12 + 4 : 0);
  return [0x4d, 0x4d, ...u16(42), ...u32(8), ...ifd0Bytes, ...(ifd1.length ? ifd(ifd1, 0) : [])];
}

const EXIF_APP1 = (tiff: number[]) => [...ascii("Exif\0\0"), ...tiff];

// Minimal JPEG factory: SOI + APP1 Exif carrying one IFD0 with the given
// (tag, SHORT value) entries + EOI. Enough structure to walk; no image data.
function jpegWithExifTags(entries: [tag: number, value: number][]): string {
  return jpegWithApp1([EXIF_APP1(tiffWithIfds(entries))]);
}

/** One Extended-XMP APP1 chunk: signature + GUID + full length + offset + data. */
function extendedXmpChunk(guid: string, fullLength: number, offset: number, data: string): number[] {
  return [
    ...ascii("http://ns.adobe.com/xmp/extension/\0"),
    ...ascii(guid.padEnd(32, "0")),
    ...u32(fullLength),
    ...u32(offset),
    ...ascii(data),
  ];
}

describe("inventoryJpegMetadata", () => {
  it("walks every EXIF IFD of the Pixel fixture, including tags piexifjs cannot see", () => {
    const inv = inventory(fixtureBinary);
    // IFD0 → tiff:, Exif/GPS/Interop IFDs → exif:
    expect(inv.exif).toContain("tiff:Make");
    expect(inv.exif).toContain("tiff:Model");
    expect(inv.exif).toContain("exif:DateTimeOriginal");
    expect(inv.exif).toContain("exif:GPSLatitude");
    expect(inv.exif).toContain("exif:GPSLongitude");
    // Absent from piexifjs's stock tag table.
    expect(inv.exif).toContain("exif:OffsetTime");
    expect(inv.exif).toContain("exif:OffsetTimeOriginal");
    expect(inv.exif).toContain("exif:OffsetTimeDigitized");
    expect(inv.exif).toContain("exif:InteroperabilityVersion");
    // Pointer tags are structure, not metadata.
    expect([...inv.exif].some((e) => /ExifTag|GPSTag|InteroperabilityTag/.test(e))).toBe(false);
  });

  it("collects the XMP namespaces of the packet, extended XMP included", () => {
    const inv = inventory(fixtureBinary);
    expect(inv.xmpNamespaces).toContain("xmpns:http://ns.google.com/photos/1.0/camera/");
    expect(inv.xmpNamespaces).toContain("xmpns:http://ns.adobe.com/xmp/note/");
    // Declared in the extended-XMP chunks, not the main packet.
    expect(inv.xmpNamespaces).toContain("xmpns:http://ns.google.com/photos/1.0/container/item/");
  });

  it("names unknown tags by hex id rather than skipping them", () => {
    const inv = inventory(jpegWithExifTags([[0x0110, 1], [0xeeee, 7]]));
    expect([...inv.exif].sort()).toEqual(["tiff:0xeeee", "tiff:Model"]);
    expect(inv.xmpNamespaces.size).toBe(0);
  });

  it("throws on a non-JPEG / unwalkable input", () => {
    expect(() => inventory("not a jpeg")).toThrow(/SOI/);
    // SOI then a truncated segment.
    expect(() => inventory("\xff\xd8\xff\xe1\xff\xff")).toThrow();
  });

  it("rejects an out-of-range IFD pointer with a clear error rather than a RangeError mid-walk", () => {
    // IFD0 offset 0 — an Exif header with no usable IFD0.
    const noIfd0 = [0x4d, 0x4d, ...u16(42), ...u32(0)];
    expect(() => inventory(jpegWithApp1([EXIF_APP1(noIfd0)]))).toThrow(/Image IFD offset 0/);
    // IFD0 pointing past the end of the TIFF payload.
    const dangling = [0x4d, 0x4d, ...u16(42), ...u32(0x1000)];
    expect(() => inventory(jpegWithApp1([EXIF_APP1(dangling)]))).toThrow(/outside the TIFF payload/);
    // Entry count that overruns the payload.
    const overrun = [0x4d, 0x4d, ...u16(42), ...u32(8), ...u16(500)];
    expect(() => inventory(jpegWithApp1([EXIF_APP1(overrun)]))).toThrow(/overruns/);
  });

  it("does not inventory IFD1 — the preview thumbnail is encoding, not metadata", () => {
    const inv = inventory(
      jpegWithApp1([EXIF_APP1(tiffWithIfds([[0x0110, 1]], [[0x0103, 6], [0x0201, 1], [0x0202, 1]]))]),
    );
    expect([...inv.exif]).toEqual(["tiff:Model"]);
  });

  it("does not read past a short APP1 when sniffing its header", () => {
    // A 4-byte APP1 ("ABCD") directly followed by an XMP APP1. The header
    // sniff must not swallow the XMP segment's bytes.
    const xmp = [...ascii("http://ns.adobe.com/xap/1.0/\0"), ...ascii('<x:xmpmeta xmlns:x="adobe:ns:meta/"/>')];
    const inv = inventory(jpegWithApp1([ascii("ABCD"), xmp]));
    expect([...inv.xmpNamespaces]).toEqual(["xmpns:adobe:ns:meta/"]);
    expect(inv.exif.size).toBe(0);
  });

  it("reassembles Extended XMP chunks by their declared offset, not segment order", () => {
    // One namespace declaration split across the chunk boundary, with the
    // chunks emitted in reverse order — joined by segment order it would read
    // `...xmlns:b="uri:b"/>` + `<rdf:RDF xmlns:a="uri:a" ` and lose one.
    const packet = '<rdf:RDF xmlns:a="uri:a" xmlns:b="uri:b"/>';
    const split = 30; // inside `xmlns:b`
    const first = packet.slice(0, split);
    const second = packet.slice(split);
    const guid = "F".repeat(32);
    const inv = inventory(jpegWithApp1([
      extendedXmpChunk(guid, packet.length, first.length, second),
      extendedXmpChunk(guid, packet.length, 0, first),
    ]));
    expect([...inv.xmpNamespaces].sort()).toEqual(["xmpns:uri:a", "xmpns:uri:b"]);
  });
});

describe("diffRemovedMetadata", () => {
  it("is empty when nothing was lost", () => {
    const inv = inventory(fixtureBinary);
    expect(diffRemovedMetadata(inv, inv)).toEqual([]);
  });

  it("reports the GPS strip AND piexifjs's blind spots after a piexif round-trip", () => {
    // The upload's EXIF write path, minus the re-encode.
    const exif = piexif.load(fixtureBinary);
    delete exif.GPS;
    const roundTripped = piexif.insert(piexif.dump(exif), fixtureBinary) as string;

    const removed = diffRemovedMetadata(
      inventory(fixtureBinary),
      inventory(roundTripped),
    );
    // Every GPS tag the fixture carried is declared…
    expect(removed).toEqual(expect.arrayContaining([
      "exif:GPSLatitude",
      "exif:GPSLatitudeRef",
      "exif:GPSLongitude",
      "exif:GPSLongitudeRef",
    ]));
    // …and so are the EXIF 2.31 tags piexifjs drops on its own round-trip —
    // the reason the inventory walks raw bytes instead of trusting piexifjs.
    expect(removed).toEqual(expect.arrayContaining([
      "exif:OffsetTime",
      "exif:OffsetTimeOriginal",
      "exif:OffsetTimeDigitized",
      "exif:InteroperabilityVersion",
    ]));
    // Sorted, stable — it is signed into the manifest.
    expect(removed).toEqual([...removed].sort());
    // Nothing that survived is reported.
    expect(removed).not.toContain("tiff:Make");
    expect(removed).not.toContain("exif:DateTimeOriginal");
    // XMP is untouched by the piexif path.
    expect(removed.some((e) => e.startsWith("xmpns:"))).toBe(false);
  });
});
