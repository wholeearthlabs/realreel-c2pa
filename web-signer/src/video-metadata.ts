// A video container's metadata, read straight off the MP4 boxes: what the
// capture says about itself, and the names of everything it carries, for the
// signed `c2pa.edited.metadata` action. FFmpeg can't list the second, because
// it doesn't see the metadata iPhones write on the video track.
//
// The names are the app's (expo-video-processor, inventoryContainerMetadata):
// `location` for any location, `mdta:<key>`, `udta:<box>` and `itsk:<item>`.

import { open } from "node:fs/promises";
import { extractContainerCoordinates, type GpsCoordinates } from "@realreel/c2pa-trust-core/upload";
import { SignerError } from "./errors.js";

export const COMMENT_KEY = "com.realreel.comment";
export const LOCATION_KEY = "com.apple.quicktime.location.ISO6709";
const CREATION_DATE_KEY = "com.apple.quicktime.creationdate";

/** The same words as the app's GPS strip and the verifier's GPS_SCRUB. */
const LOCATION_NAME = /location|gps|coordinate|iso6709|xyz|geo|loci/i;

export interface VideoMetadata {
  /** As displayed, with the track's rotation applied. */
  width: number;
  height: number;
  /** Seconds. */
  duration: number;
  /** ISO 8601, to the second. */
  creationTime: string | null;
  /** The capture app's own tag (`com.realreel.comment`). */
  comment: string | null;
  coordinates: GpsCoordinates | null;
  /** The text `coordinates` was read from. */
  locationText: string | null;
  names: ReadonlySet<string>;
}

// The moov box holds the metadata and the sample tables: about 1 MB for each
// ten minutes of video.
const MAX_MOOV_BYTES = 64 * 1024 * 1024;
const MAX_TOP_LEVEL_BOXES = 1000;

interface Box {
  type: string;
  body: Buffer;
}

function boxes(parent: Buffer): Box[] {
  const found: Box[] = [];
  for (let at = 0; at + 8 <= parent.length; ) {
    let size = parent.readUInt32BE(at);
    let header = 8;
    if (size === 1 && at + 16 <= parent.length) {
      size = Number(parent.readBigUInt64BE(at + 8));
      header = 16;
    } else if (size === 0) size = parent.length - at;
    if (size < header || at + size > parent.length) break;
    const type = parent.toString("latin1", at + 4, at + 8);
    found.push({ type, body: parent.subarray(at + header, at + size) });
    at += size;
  }
  return found;
}

const child = (parent: Buffer, type: string) => boxes(parent).find((b) => b.type === type)?.body;

/** The moov box of a file, or of a file already in memory. */
async function readMoov(video: string | Buffer): Promise<Buffer | undefined> {
  if (typeof video !== "string") return child(video, "moov");
  const file = await open(video);
  try {
    const { size: end } = await file.stat();
    const header = Buffer.alloc(16);
    for (let at = 0, n = 0; at + 8 <= end && n < MAX_TOP_LEVEL_BOXES; n++) {
      await file.read(header, 0, 16, at);
      const short = header.readUInt32BE(0);
      const start = short === 1 ? 16 : 8;
      const size = short === 1 ? Number(header.readBigUInt64BE(8)) : short || end - at;
      if (size < start || at + size > end) return undefined;
      if (header.toString("latin1", 4, 8) === "moov") {
        if (size > MAX_MOOV_BYTES) return undefined;
        const moov = Buffer.alloc(size - start);
        await file.read(moov, 0, moov.length, at + start);
        return moov;
      }
      at += size;
    }
    return undefined;
  } finally {
    await file.close();
  }
}

/** The items of a `meta` box, as [name, value]. */
function metaItems(meta: Buffer): [string, Buffer][] {
  // MP4 starts it with a version, QuickTime doesn't.
  const body = meta.toString("latin1", 4, 8) === "hdlr" ? meta : meta.subarray(4);
  const keys: string[] = [];
  const table = child(body, "keys");
  if (table) {
    for (let at = 8; at + 8 <= table.length; ) {
      const size = table.readUInt32BE(at);
      if (size < 8) break;
      keys.push(table.toString("utf8", at + 8, at + size));
      at += size;
    }
  }
  return boxes(child(body, "ilst") ?? Buffer.alloc(0)).map(({ type, body: item }) => {
    const key = keys[Buffer.from(type, "latin1").readUInt32BE(0) - 1];
    // After the data's type and locale.
    const value = child(item, "data")?.subarray(8) ?? Buffer.alloc(0);
    return [key === undefined ? `itsk:${type}` : `mdta:${key}`, value];
  });
}

/** Every item of a `moov` or `trak` box. */
function items(parent: Buffer): [string, Buffer][] {
  return boxes(parent).flatMap(({ type, body }): [string, Buffer][] => {
    if (type === "meta") return metaItems(body);
    if (type !== "udta") return [];
    return boxes(body).flatMap((b): [string, Buffer][] =>
      b.type === "meta" ? metaItems(b.body) : [[`udta:${b.type}`, b.body]],
    );
  });
}

/** Latitude then longitude at the start of an ISO 6709 text, as the app reads it. */
function parseLocation(text: string): GpsCoordinates | null {
  const [latitude, longitude] = [...text.matchAll(/[+-]\d+\.?\d*/g)].map((m) => Number(m[0]));
  return extractContainerCoordinates({ latitude, longitude });
}

const MAC_EPOCH_SECONDS = 2_082_844_800;

const isoSeconds = (ms: number) =>
  Number.isFinite(ms) ? new Date(ms).toISOString().replace(/\.\d+Z$/, "Z") : null;

/** The mvhd or mdhd style header: version 1 widens the two dates. */
function movieHeader(mvhd: Buffer): { created: number; duration: number } {
  const wide = mvhd[0] === 1;
  const created = wide ? Number(mvhd.readBigUInt64BE(4)) : mvhd.readUInt32BE(4);
  const timescale = mvhd.readUInt32BE(wide ? 20 : 12);
  const ticks = wide ? Number(mvhd.readBigUInt64BE(24)) : mvhd.readUInt32BE(16);
  return { created, duration: ticks / timescale };
}

function displaySize(tkhd: Buffer): { width: number; height: number } {
  const matrix = tkhd[0] === 1 ? 52 : 40;
  // Fixed point, so the first entry is zero only for a quarter turn.
  const turned = tkhd.readInt32BE(matrix) === 0;
  const [width, height] = [tkhd.readUInt32BE(matrix + 36) >>> 16, tkhd.readUInt32BE(matrix + 40) >>> 16];
  return turned ? { width: height, height: width } : { width, height };
}

export async function readVideoMetadata(video: string | Buffer): Promise<VideoMetadata> {
  const moov = await readMoov(video);
  try {
    const tracks = boxes(moov!).filter((b) => b.type === "trak");
    const picture = tracks.find(
      ({ body }) => child(child(body, "mdia")!, "hdlr")?.toString("latin1", 8, 12) === "vide",
    )!;
    const { created, duration } = movieHeader(child(moov!, "mvhd")!);
    const { width, height } = displaySize(child(picture.body, "tkhd")!);
    if (!(duration > 0 && width > 0 && height > 0)) throw new Error("no duration or picture size");

    const movieItems = items(moov!);
    const clean = (value: string) => value.replace(/\0+$/, "");
    const text = (key: string) => {
      const value = movieItems.find(([name]) => name === `mdta:${key}`)?.[1];
      return value ? clean(value.toString("utf8")) : null;
    };
    let coordinates: GpsCoordinates | null = null;
    let locationText: string | null = null;
    for (const [name, value] of movieItems) {
      // The udta box starts with a length and a language.
      if (name === `mdta:${LOCATION_KEY}`) locationText = clean(value.toString("utf8"));
      else if (name === "udta:\xa9xyz") locationText = clean(value.toString("latin1", 4));
      else continue;
      coordinates = parseLocation(locationText);
      if (coordinates) break;
    }

    const all = [...movieItems, ...tracks.flatMap(({ body }) => items(body))];
    return {
      width,
      height,
      duration,
      creationTime:
        isoSeconds(Date.parse(text(CREATION_DATE_KEY) ?? "")) ??
        (created ? isoSeconds((created - MAC_EPOCH_SECONDS) * 1000) : null),
      comment: text(COMMENT_KEY),
      coordinates,
      locationText: coordinates && locationText,
      names: new Set(all.map(([name]) => (LOCATION_NAME.test(name) ? "location" : name))),
    };
  } catch (e) {
    throw new SignerError("UNSUPPORTED_MEDIA", `the video can't be read: ${String(e)}`, 422, { cause: e });
  }
}
