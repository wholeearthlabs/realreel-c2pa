// Puts the watermark on a posted JPEG and changes nothing else: only the JPEG
// blocks under the badge, chip and QR tile are replaced (`jpegtran -drop`,
// requantized to the photo's own quality with `-trim`). The rest of the picture
// is copied, not re-encoded, and so are all its metadata and an HDR gain map.
// Decoded, the picture differs outside those blocks only in a seam about a
// pixel wide, from chroma upsampling across their edges.
//
// Needs djpeg, cjpeg and jpegtran (libjpeg-turbo), FFmpeg and ImageMagick.

import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import type { WatermarkRequest } from "./protocol.js";
import { prepareOverlay, type Assets } from "./watermark.js";

const run = promisify(execFile);
const TOOL_TIMEOUT_MS = 60_000;
const MAX_OUTPUT_BYTES = 256 * 1024 * 1024;

/** The photo isn't a JPEG this can watermark. */
export class UnsupportedPhoto extends Error {}

// ---------------------------------------------------------------------------
// JPEG structure
// ---------------------------------------------------------------------------

interface Segment {
  marker: number;
  start: number;
  end: number;
}

/** The first image's segments up to its scan, and where it ends. What follows
 * (an MPF gain map) is someone else's. */
function readPrimary(jpeg: Buffer): { segments: Segment[]; end: number } {
  if (jpeg[0] !== 0xff || jpeg[1] !== 0xd8) throw new UnsupportedPhoto("not a JPEG");
  const segments: Segment[] = [];
  let at = 2;
  for (;;) {
    if (at + 4 > jpeg.length || jpeg[at] !== 0xff) throw new UnsupportedPhoto("malformed JPEG");
    const marker = jpeg[at + 1]!;
    const end = at + 2 + jpeg.readUInt16BE(at + 2);
    if (end > jpeg.length) throw new UnsupportedPhoto("malformed JPEG");
    segments.push({ marker, start: at, end });
    at = end;
    if (marker === 0xda) break;
  }
  // In entropy-coded data every 0xFF is followed by 0x00, a restart marker or
  // fill. A progressive JPEG has more scans, each after segments of its own.
  while (at + 1 < jpeg.length) {
    const next = jpeg[at + 1]!;
    if (jpeg[at] !== 0xff || next === 0x00 || next === 0xff || (next >= 0xd0 && next <= 0xd7)) {
      at++;
    } else if (next === 0xd9) {
      return { segments, end: at + 2 };
    } else if (at + 4 <= jpeg.length) {
      at += 2 + jpeg.readUInt16BE(at + 2);
    } else {
      break;
    }
  }
  throw new UnsupportedPhoto("the JPEG has no end");
}

interface Frame {
  width: number;
  height: number;
  /** Each component's sampling, as cjpeg's -sample takes it. */
  sampling: string;
  /** The block grid jpegtran -drop aligns to. */
  mcu: { w: number; h: number };
}

function readFrame(jpeg: Buffer, segments: Segment[]): Frame {
  // Baseline, extended or progressive Huffman: what jpegtran can transcode.
  const sof = segments.find(({ marker }) => marker === 0xc0 || marker === 0xc1 || marker === 0xc2);
  if (!sof) throw new UnsupportedPhoto("unsupported JPEG coding");
  const height = jpeg.readUInt16BE(sof.start + 5);
  const width = jpeg.readUInt16BE(sof.start + 7);
  const count = jpeg[sof.start + 9]!;
  if (count !== 3) throw new UnsupportedPhoto(`${count} color components`);
  const factors = [0, 1, 2].map((i) => {
    const hv = jpeg[sof.start + 11 + i * 3]!;
    return { h: hv >> 4, v: hv & 15 };
  });
  const maxH = Math.max(...factors.map((f) => f.h));
  const maxV = Math.max(...factors.map((f) => f.v));
  return {
    width,
    height,
    sampling: factors.map((f) => `${f.h}x${f.v}`).join(","),
    mcu: { w: maxH * 8, h: maxV * 8 },
  };
}

/** The primary image without its C2PA manifest (APP11), which the signer replaces. */
function primaryWithoutManifest(jpeg: Buffer, segments: Segment[], end: number): Buffer {
  const scan = segments.at(-1)!;
  return Buffer.concat([
    jpeg.subarray(0, 2),
    ...segments.filter(({ marker }) => marker !== 0xeb).map(({ start, end }) => jpeg.subarray(start, end)),
    jpeg.subarray(scan.end, end),
  ]);
}

/**
 * Points the MPF index (CIPA DC-007) at the images after a primary that is now
 * `primary.length` bytes long. `before` is the original file and its primary's
 * length. Offsets count from the MPF header, which may itself have moved.
 */
function fixMpf(out: Buffer, primaryLength: number, before: { file: Buffer; primaryLength: number }): void {
  const locate = (b: Buffer, limit: number) => {
    const at = b.subarray(0, limit).indexOf("MPF\0", 0, "latin1");
    return at < 0 ? -1 : at + 4;
  };
  const tiff = locate(out, primaryLength);
  const oldTiff = locate(before.file, before.primaryLength);
  if (tiff < 0 || oldTiff < 0) return;
  const little = out.toString("latin1", tiff, tiff + 2) === "II";
  const u16 = (b: Buffer, o: number) => (little ? b.readUInt16LE(o) : b.readUInt16BE(o));
  const u32 = (b: Buffer, o: number) => (little ? b.readUInt32LE(o) : b.readUInt32BE(o));
  const set32 = (v: number, o: number) => (little ? out.writeUInt32LE(v, o) : out.writeUInt32BE(v, o));
  const ifd = tiff + u32(out, tiff + 4);
  for (let k = 0; k < u16(out, ifd); k++) {
    const entry = ifd + 2 + k * 12;
    if (u16(out, entry) !== 0xb002) continue; // MPEntry
    const count = u32(out, entry + 4) / 16;
    const list = tiff + u32(out, entry + 8);
    for (let i = 0; i < count; i++) {
      const image = list + i * 16;
      if (i === 0) {
        set32(primaryLength, image + 4);
        continue;
      }
      // Same distance past the primary's end as before.
      const oldAbsolute = oldTiff + u32(before.file, oldTiff - tiff + image + 8);
      set32(primaryLength + (oldAbsolute - before.primaryLength) - tiff, image + 8);
    }
  }
}

// ---------------------------------------------------------------------------
// Pixels (binary PPM, as djpeg writes and FFmpeg reads)
// ---------------------------------------------------------------------------

interface Pixels {
  width: number;
  height: number;
  rgb: Buffer;
}

function readPpm(file: Buffer): Pixels {
  const header = /^P6\s+(\d+)\s+(\d+)\s+255\s/.exec(file.toString("latin1", 0, 64));
  if (!header) throw new Error("not an 8-bit PPM");
  const width = Number(header[1]);
  const height = Number(header[2]);
  return { width, height, rgb: file.subarray(header[0].length, header[0].length + width * height * 3) };
}

function crop({ width, rgb }: Pixels, { x0, y0, x1, y1 }: Region): Buffer {
  const rows: Buffer[] = [Buffer.from(`P6\n${x1 - x0} ${y1 - y0}\n255\n`, "latin1")];
  for (let y = y0; y < y1; y++) rows.push(rgb.subarray((y * width + x0) * 3, (y * width + x1) * 3));
  return Buffer.concat(rows);
}

interface Region {
  x0: number;
  y0: number;
  x1: number;
  y1: number;
}

/** The blocks of the grid that the drawing changed, joined where they touch. */
function changedRegions(before: Pixels, after: Pixels, mcu: Frame["mcu"]): Region[] {
  const { width, height } = before;
  const columns = Math.ceil(width / mcu.w);
  const rows = Math.ceil(height / mcu.h);
  const changed = new Uint8Array(columns * rows);
  for (let i = 0; i < width * height; i++) {
    const p = i * 3;
    if (before.rgb[p] === after.rgb[p] && before.rgb[p + 1] === after.rgb[p + 1] && before.rgb[p + 2] === after.rgb[p + 2]) {
      continue;
    }
    changed[Math.floor(Math.floor(i / width) / mcu.h) * columns + Math.floor((i % width) / mcu.w)] = 1;
  }
  const regions: Region[] = [];
  const seen = new Uint8Array(columns * rows);
  for (let first = 0; first < changed.length; first++) {
    if (!changed[first] || seen[first]) continue;
    const region = { x0: Infinity, y0: Infinity, x1: 0, y1: 0 };
    const stack = [first];
    seen[first] = 1;
    while (stack.length > 0) {
      const block = stack.pop()!;
      const bx = block % columns;
      const by = Math.floor(block / columns);
      region.x0 = Math.min(region.x0, bx * mcu.w);
      region.y0 = Math.min(region.y0, by * mcu.h);
      region.x1 = Math.max(region.x1, Math.min(width, (bx + 1) * mcu.w));
      region.y1 = Math.max(region.y1, Math.min(height, (by + 1) * mcu.h));
      for (const [dx, dy] of [[1, 0], [-1, 0], [0, 1], [0, -1]] as const) {
        const nx = bx + dx;
        const ny = by + dy;
        const next = ny * columns + nx;
        if (nx >= 0 && ny >= 0 && nx < columns && ny < rows && changed[next] && !seen[next]) {
          seen[next] = 1;
          stack.push(next);
        }
      }
    }
    regions.push(region);
  }
  return regions;
}

// ---------------------------------------------------------------------------
// The watermark
// ---------------------------------------------------------------------------

export async function watermarkPhoto(
  photo: Buffer,
  avatar: Buffer | null,
  request: Omit<WatermarkRequest, "avatarBytes">,
  assets: Assets,
  dir: string,
  signal: AbortSignal,
): Promise<{ jpeg: Buffer; width: number; height: number }> {
  const tool = (command: string, args: string[]) =>
    run(command, args, { signal, timeout: TOOL_TIMEOUT_MS, maxBuffer: MAX_OUTPUT_BYTES, encoding: "buffer" });
  const at = (name: string) => join(dir, name);

  const { segments, end } = readPrimary(photo);
  const frame = readFrame(photo, segments);
  let primary = primaryWithoutManifest(photo, segments, end);
  await writeFile(at("primary.jpg"), primary);

  await tool("djpeg", ["-ppm", "-outfile", at("base.ppm"), at("primary.jpg")]);
  const overlay = await prepareOverlay(request, avatar, frame, assets, dir, signal);
  await tool("ffmpeg", [
    "-y", "-hide_banner", "-loglevel", "error", "-nostdin",
    "-i", at("base.ppm"),
    ...overlay.inputs.flatMap((input) => ["-i", input]),
    "-filter_complex", overlay.filterGraph,
    "-map", "[vout]", "-frames:v", "1", "-update", "1",
    "-c:v", "ppm", "-pix_fmt", "rgb24", at("drawn.ppm"),
  ]);
  const before = readPpm(await readFile(at("base.ppm")));
  const after = readPpm(await readFile(at("drawn.ppm")));
  if (before.width !== frame.width || after.width !== frame.width || after.height !== frame.height) {
    throw new Error("decoded size differs from the JPEG's");
  }

  for (const region of changedRegions(before, after, frame.mcu)) {
    await writeFile(at("region.ppm"), crop(after, region));
    await tool("cjpeg", ["-quality", "100", "-sample", frame.sampling, "-outfile", at("region.jpg"), at("region.ppm")]);
    await writeFile(at("current.jpg"), primary);
    ({ stdout: primary } = await tool("jpegtran", [
      "-copy", "all", "-optimize", "-trim",
      "-drop", `+${region.x0}+${region.y0}`, at("region.jpg"),
      at("current.jpg"),
    ]));
  }

  const jpeg = Buffer.concat([primary, photo.subarray(end)]);
  fixMpf(jpeg, primary.length, { file: photo, primaryLength: end });
  return { jpeg, width: frame.width, height: frame.height };
}
