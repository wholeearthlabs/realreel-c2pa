// Which metadata a re-encode dropped, for the signed `c2pa.edited.metadata`
// action. Tags are read straight off the TIFF structure, because the library
// that rewrites the EXIF can't see the ones it drops.
//
// Entries are `tiff:<Tag>` for IFD0, `exif:<Tag>` for the Exif, GPS and Interop
// IFDs and `xmpns:<uri>` for each XMP namespace. Not inventoried: the ICC
// profile, MPF, gain map, JFIF and preview thumbnail, which the encoder rebuilds
// and the declared transcode covers.

import { EXIF_TAG_SUPPLEMENT, type ExifTagTable } from "./exif-tags.js";

export interface JpegMetadataInventory {
  exif: ReadonlySet<string>;
  xmpNamespaces: ReadonlySet<string>;
}

// These link the IFDs together; they are structure, not metadata.
const EXIF_IFD_POINTER = 0x8769;
const GPS_IFD_POINTER = 0x8825;
const INTEROP_IFD_POINTER = 0xa005;
const POINTER_TAGS: ReadonlySet<number> = new Set([
  EXIF_IFD_POINTER,
  GPS_IFD_POINTER,
  INTEROP_IFD_POINTER,
]);

// piexifjs's TAGS table keys IFD0/IFD1 as "Image" (aliased "0th"/"1st").
type PiexifIfdName = "Image" | "Exif" | "GPS" | "Interop";

function tagName(ifd: PiexifIfdName, tag: number, tags: ExifTagTable): string {
  const known = tags[ifd]?.[tag]?.name;
  if (known) return known;
  const supplement = ifd === "Image" ? undefined : EXIF_TAG_SUPPLEMENT[ifd][tag]?.name;
  if (supplement) return supplement;
  return `0x${tag.toString(16).padStart(4, "0")}`;
}

function tagEntry(ifd: PiexifIfdName, tag: number, tags: ExifTagTable): string {
  return `${ifd === "Image" ? "tiff" : "exif"}:${tagName(ifd, tag, tags)}`;
}

class ByteReader {
  constructor(private readonly data: string) {}
  get length(): number {
    return this.data.length;
  }
  u8(at: number): number {
    if (at < 0 || at >= this.data.length) {
      throw new RangeError(`read past end of data at ${at}`);
    }
    return this.data.charCodeAt(at) & 0xff;
  }
  u16(at: number, littleEndian: boolean): number {
    const a = this.u8(at);
    const b = this.u8(at + 1);
    return littleEndian ? a | (b << 8) : (a << 8) | b;
  }
  u32(at: number, littleEndian: boolean): number {
    const a = this.u16(at, littleEndian);
    const b = this.u16(at + 2, littleEndian);
    // >>> 0 keeps the result unsigned.
    return (littleEndian ? a | (b << 16) : (a << 16) | b) >>> 0;
  }
  ascii(at: number, length: number): string {
    return this.data.slice(at, at + length);
  }
}

const EXIF_HEADER = "Exif\0\0";
const XMP_HEADER = "http://ns.adobe.com/xap/1.0/\0";
const XMP_EXTENSION_HEADER = "http://ns.adobe.com/xmp/extension/\0";
// Extended XMP chunk header after the signature: 32-byte GUID, 4-byte full
// packet length, 4-byte offset of this chunk within the packet.
const XMP_EXTENSION_GUID_LENGTH = 32;
const XMP_EXTENSION_CHUNK_HEADER_LENGTH = XMP_EXTENSION_GUID_LENGTH + 4 + 4;

/** Add an IFD's tags to `out` and return the pointers to other IFDs it holds. */
function walkIfd(
  tiff: ByteReader,
  offset: number,
  littleEndian: boolean,
  ifd: PiexifIfdName,
  tags: ExifTagTable,
  out: Set<string>,
): Map<number, number> {
  // The IFD0 pointer sits at TIFF offset 4, so no IFD can start before 8.
  if (offset < 8 || offset + 2 > tiff.length) {
    throw new Error(`EXIF: ${ifd} IFD offset ${offset} outside the TIFF payload`);
  }
  const count = tiff.u16(offset, littleEndian);
  if (offset + 2 + count * 12 > tiff.length) {
    throw new Error(`EXIF: ${ifd} IFD at ${offset} (${count} entries) overruns the TIFF payload`);
  }
  const pointers = new Map<number, number>();
  for (let i = 0; i < count; i++) {
    const entry = offset + 2 + i * 12;
    const tag = tiff.u16(entry, littleEndian);
    if (POINTER_TAGS.has(tag)) {
      pointers.set(tag, tiff.u32(entry + 8, littleEndian));
      continue;
    }
    out.add(tagEntry(ifd, tag, tags));
  }
  return pointers;
}

/** Inventory IFD0 and the Exif, GPS and Interop IFDs it points to. */
function inventoryTiff(tiffData: string, tags: ExifTagTable, out: Set<string>): void {
  const tiff = new ByteReader(tiffData);
  const order = tiff.ascii(0, 2);
  let littleEndian: boolean;
  if (order === "II") littleEndian = true;
  else if (order === "MM") littleEndian = false;
  else throw new Error(`EXIF: unknown TIFF byte order "${order}"`);
  if (tiff.u16(2, littleEndian) !== 42) {
    throw new Error("EXIF: bad TIFF magic");
  }
  const ifd0Pointers = walkIfd(tiff, tiff.u32(4, littleEndian), littleEndian, "Image", tags, out);
  const exifOffset = ifd0Pointers.get(EXIF_IFD_POINTER);
  if (exifOffset) {
    const exifPointers = walkIfd(tiff, exifOffset, littleEndian, "Exif", tags, out);
    const interopOffset = exifPointers.get(INTEROP_IFD_POINTER);
    if (interopOffset) walkIfd(tiff, interopOffset, littleEndian, "Interop", tags, out);
  }
  const gpsOffset = ifd0Pointers.get(GPS_IFD_POINTER);
  if (gpsOffset) walkIfd(tiff, gpsOffset, littleEndian, "GPS", tags, out);
}

const XMLNS_RE = /xmlns:([A-Za-z_][\w.-]*)\s*=\s*"([^"]+)"/g;

/** Every namespace URI declared via xmlns: in an XMP packet (or fragment). */
function inventoryXmpNamespaces(packet: string, out: Set<string>): void {
  for (const match of packet.matchAll(XMLNS_RE)) {
    out.add(`xmpns:${match[2]}`);
  }
}

/**
 * Inventory a JPEG given as a binary string (one char per byte). `tags` is
 * piexifjs's `TAGS` table. Throws on a structure it can't walk; callers then
 * reject the upload.
 */
export function inventoryJpegMetadata(binary: string, tags: ExifTagTable): JpegMetadataInventory {
  const jpeg = new ByteReader(binary);
  if (jpeg.u8(0) !== 0xff || jpeg.u8(1) !== 0xd8) {
    throw new Error("JPEG: missing SOI marker");
  }
  const exif = new Set<string>();
  const xmpNamespaces = new Set<string>();
  let sawExif = false;
  // Extended XMP chunks by packet GUID, joined in offset order below: a
  // namespace declaration can be split across two.
  const extendedXmp = new Map<string, { offset: number; data: string }[]>();

  let offset = 2;
  while (offset + 4 <= jpeg.length) {
    if (jpeg.u8(offset) !== 0xff) {
      throw new Error(`JPEG: expected marker at ${offset}`);
    }
    const marker = jpeg.u8(offset + 1);
    // Padding / standalone markers carry no length.
    if (marker === 0xff) {
      offset += 1;
      continue;
    }
    if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      offset += 2;
      continue;
    }
    if (marker === 0xda || marker === 0xd9) break; // SOS / EOI: metadata is behind us
    const length = jpeg.u16(offset + 2, false);
    if (length < 2 || offset + 2 + length > jpeg.length) {
      throw new Error(`JPEG: bad segment length at ${offset}`);
    }
    const payloadStart = offset + 4;
    const payloadLength = length - 2;
    if (marker === 0xe1) {
      const head = jpeg.ascii(payloadStart, Math.min(XMP_EXTENSION_HEADER.length, payloadLength));
      if (head.startsWith(EXIF_HEADER)) {
        // Decoders and piexifjs use the first Exif segment only.
        if (!sawExif) {
          sawExif = true;
          inventoryTiff(
            binary.slice(payloadStart + EXIF_HEADER.length, payloadStart + payloadLength),
            tags,
            exif,
          );
        }
      } else if (head.startsWith(XMP_HEADER)) {
        inventoryXmpNamespaces(
          binary.slice(payloadStart + XMP_HEADER.length, payloadStart + payloadLength),
          xmpNamespaces,
        );
      } else if (head === XMP_EXTENSION_HEADER) {
        const guidStart = payloadStart + XMP_EXTENSION_HEADER.length;
        const chunkStart = guidStart + XMP_EXTENSION_CHUNK_HEADER_LENGTH;
        if (chunkStart <= payloadStart + payloadLength) {
          const guid = binary.slice(guidStart, guidStart + XMP_EXTENSION_GUID_LENGTH);
          const chunkOffset = jpeg.u32(guidStart + XMP_EXTENSION_GUID_LENGTH + 4, false);
          const chunks = extendedXmp.get(guid) ?? [];
          chunks.push({ offset: chunkOffset, data: binary.slice(chunkStart, payloadStart + payloadLength) });
          extendedXmp.set(guid, chunks);
        }
      }
    }
    offset += 2 + length;
  }
  for (const chunks of extendedXmp.values()) {
    chunks.sort((a, b) => a.offset - b.offset);
    inventoryXmpNamespaces(chunks.map((c) => c.data).join(""), xmpNamespaces);
  }
  return { exif, xmpNamespaces };
}

/** Entries in `before` and not in `after`, sorted because the list is signed. */
export function diffRemovedMetadata(
  before: JpegMetadataInventory,
  after: JpegMetadataInventory,
): string[] {
  const removed: string[] = [];
  for (const entry of before.exif) if (!after.exif.has(entry)) removed.push(entry);
  for (const entry of before.xmpNamespaces) {
    if (!after.xmpNamespaces.has(entry)) removed.push(entry);
  }
  return removed.sort();
}
