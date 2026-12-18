import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect, type Http2Server } from "node:http2";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import {
  decodeHeader,
  encodeHeader,
  type StillsResult,
  type TranscodeRequest,
  type TranscodeResult,
  type WatermarkProgress,
  type WatermarkRequest,
  type WatermarkResult,
} from "../src/protocol.js";
import { boxes, child } from "../src/mp4-boxes.js";
import { buildServer } from "../src/server.js";

const dir = mkdtempSync(join(tmpdir(), "transcoder-test-"));
const file = (name: string) => join(dir, name);
const ffmpeg = (...args: string[]) => execFileSync("ffmpeg", ["-v", "error", "-y", ...args]);

let server: Http2Server;
let url: string;

beforeAll(async () => {
  // Stored sideways with a rotation flag, as phones record portrait video. As
  // displayed (1080x1920): red, green / blue, white. The first second is gray.
  const quadrants =
    "color=white:s=1920x1080:r=30,drawbox=0:540:960:540:red:fill,drawbox=0:0:960:540:lime:fill," +
    "drawbox=960:540:960:540:blue:fill,drawbox=0:0:1920:1080:gray:fill:enable='lt(t,1)'";
  ffmpeg(
    ...["-f", "lavfi", "-i", quadrants, "-f", "lavfi", "-i", "sine", "-t", "3"],
    ...["-pix_fmt", "yuv420p", "-c:a", "aac", file("flat.mp4")],
  );
  ffmpeg(
    ...["-display_rotation", "-90", "-i", file("flat.mp4"), "-c", "copy"],
    ...["-metadata", "location=+40.6892-074.0445/", file("source.mp4")],
  );
  process.env.WATERMARK_ASSETS_DIR = watermarkAssets();
  server = buildServer();
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterAll(() => {
  server.close();
  rmSync(dir, { recursive: true });
});

async function post<T>(path: string, body: Buffer, request: object = {}) {
  const session = connect(url);
  const stream = session.request({ ":method": "POST", ":path": path, "x-request": encodeHeader(request) });
  stream.end(body);
  const headers = await new Promise<Record<string, unknown>>((resolve) => stream.once("response", resolve));
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(chunk as Buffer);
  session.close();
  return {
    status: headers[":status"],
    result: decodeHeader<T & { error?: string }>(headers["x-result"]),
    body: Buffer.concat(chunks),
  };
}

const request = (changes: Partial<TranscodeRequest> = {}): TranscodeRequest => ({
  clip: null,
  rotation: 0,
  cover: 2,
  creationTime: null,
  tags: {},
  ...changes,
});

function probe(path: string) {
  const json = execFileSync("ffprobe", ["-v", "error", "-of", "json", "-show_streams", "-show_format", path]);
  return JSON.parse(json.toString()) as { streams: Record<string, any>[]; format: Record<string, any> };
}

const pixels = (path: string, size: string) =>
  ffmpeg("-i", path, "-frames:v", "1", "-vf", `format=rgb24,scale=${size}:flags=area`, "-f", "rawvideo", "-pix_fmt", "rgb24", "-");

/** The colors in the middle of each quadrant of a file's first frame. */
function corners(path: string): string[] {
  const rgb = pixels(path, "2:2");
  const name = (r: number, g: number, b: number) =>
    ({ "100": "red", "010": "green", "001": "blue", "111": "white" })[
      [r, g, b].map((v) => (v > 160 ? 1 : 0)).join("")
    ] ?? "gray";
  return [0, 3, 6, 9].map((at) => name(rgb[at]!, rgb[at + 1]!, rgb[at + 2]!));
}

it("trims, turns and scales a video, and takes the cover from it", async () => {
  const { status, result, body } = await post<TranscodeResult>(
    "/transcode",
    readFileSync(file("source.mp4")),
    request({
      clip: { start: 1.5, end: 2.5 },
      rotation: 90,
      creationTime: "2026-12-17T16:44:58Z",
      tags: { "com.realreel.comment": '{"realreel":{}}' },
    }),
  );
  expect(status).toBe(200);
  expect(result).toMatchObject({ width: 1920, height: 1080, resized: false });
  expect(result.duration).toBeCloseTo(1, 1);

  writeFileSync(file("out.mp4"), body.subarray(0, result.videoBytes));
  writeFileSync(file("out.jpg"), body.subarray(result.videoBytes));
  const turned = ["blue", "red", "white", "green"];
  expect(corners(file("out.mp4"))).toEqual(turned);
  expect(corners(file("out.jpg"))).toEqual(turned);

  const { streams, format } = probe(file("out.mp4"));
  expect(streams.map((s) => [s.codec_name, s.pix_fmt])).toEqual([["h264", "yuv420p"], ["aac", undefined]]);
  expect(streams[0]!.side_data_list).toBeUndefined();
  expect(format.tags["creation_time"]).toMatch(/^2026-12-17T16:44:58/);
  expect(format.tags["com.realreel.comment"]).toBe('{"realreel":{}}');
  expect(JSON.stringify(format.tags)).not.toContain("40.68");
});

it("leaves no sound from before the cut in the file", async () => {
  // One key frame, so the cut falls far from it.
  ffmpeg(
    ...["-f", "lavfi", "-i", "testsrc2=s=320x240:r=30", "-f", "lavfi", "-i", "sine", "-t", "3"],
    ...["-g", "90", "-pix_fmt", "yuv420p", "-c:a", "aac", file("long-gop.mp4")],
  );
  const { result, body } = await post<TranscodeResult>(
    "/transcode",
    readFileSync(file("long-gop.mp4")),
    request({ clip: { start: 2, end: 3 }, cover: 2 }),
  );
  writeFileSync(file("cut.mp4"), body.subarray(0, result.videoBytes));
  const sound = execFileSync("ffprobe", [
    ...["-v", "error", "-ignore_editlist", "1", "-select_streams", "a", "-count_packets"],
    ...["-show_entries", "stream=nb_read_packets,sample_rate", "-of", "json", file("cut.mp4")],
  ]);
  const [{ nb_read_packets, sample_rate }] = JSON.parse(sound.toString()).streams;
  expect((nb_read_packets * 1024) / sample_rate).toBeLessThan(1.1);
});

it("gives the cover the video's colors, at an offset that isn't quite zero", async () => {
  ffmpeg(
    ...["-f", "lavfi", "-i", "color=0x20C040:s=320x240:r=30,scale=out_color_matrix=bt709"],
    ...["-t", "1", "-pix_fmt", "yuv420p", "-colorspace", "bt709", file("green.mp4")],
  );
  const { result, body } = await post<TranscodeResult>(
    "/transcode",
    readFileSync(file("green.mp4")),
    request({ clip: { start: 0.3, end: 0.9 }, cover: 0.1 + 0.2 }),
  );
  writeFileSync(file("green.jpg"), body.subarray(result.videoBytes));
  const [r, g, b] = pixels(file("green.jpg"), "1:1");
  expect(Math.max(Math.abs(r! - 0x20), Math.abs(g! - 0xc0), Math.abs(b! - 0x40))).toBeLessThan(12);
});

it("brings a tall video down to 1080 high, rounding to even as the iPhone does", async () => {
  const { result } = await post<TranscodeResult>("/transcode", readFileSync(file("source.mp4")), request());
  expect(result).toMatchObject({ width: 606, height: 1080, resized: true });
  expect(result.duration).toBeCloseTo(3, 1);
});

const hlg = "setparams=color_primaries=bt2020:color_trc=arib-std-b67:colorspace=bt2020nc";

it("keeps HDR", async () => {
  ffmpeg(
    ...["-f", "lavfi", "-i", `testsrc2=s=640x360:r=30,format=yuv420p10le,${hlg}`, "-t", "0.5"],
    ...["-c:v", "libx265", "-x265-params", "log-level=error", file("hdr.mp4")],
  );
  const { result, body } = await post<TranscodeResult>("/transcode", readFileSync(file("hdr.mp4")), request());
  writeFileSync(file("hdr-out.mp4"), body.subarray(0, result.videoBytes));
  expect(probe(file("hdr-out.mp4")).streams).toMatchObject([
    { codec_name: "hevc", codec_tag_string: "hvc1", pix_fmt: "yuv420p10le", color_transfer: "arib-std-b67" },
  ]);
  // Never enlarged, and a video without sound stays without.
  expect(result).toMatchObject({ width: 640, height: 360, resized: false });
});

it("makes one sheet of stills", async () => {
  const { result, body } = await post<StillsResult>("/stills", readFileSync(file("source.mp4")));
  expect(result).toEqual({
    ...{ count: 12, columns: 10, rows: 2, step: expect.closeTo(0.25, 2) },
    sheetBytes: body.length,
  });
  writeFileSync(file("stills.jpg"), body);
  expect(probe(file("stills.jpg")).streams).toMatchObject([{ width: 2700, height: 960 }]);
});

it("refuses what isn't a video it can read", async () => {
  ffmpeg("-i", file("flat.mp4"), "-c:v", "copy", "-c:a", "ac3", file("ac3.mp4"));
  for (const body of [Buffer.from("not a video"), readFileSync(file("ac3.mp4"))]) {
    expect((await post("/transcode", body, request())).status).toBe(422);
  }
});

/** A Pixel photo as uploads post it: EXIF, XMP and a color profile, a C2PA
 * manifest, and an HDR gain map that an MPF index points to. */
const posted = () => readFileSync(new URL("../../verifier/__tests__/fixtures/pixel-uploaded.jpg", import.meta.url));

/** The segments before the picture. */
function headerSegments(jpeg: Buffer): Buffer[] {
  const found: Buffer[] = [];
  for (let at = 2; jpeg[at + 1] !== 0xda; at += 2 + jpeg.readUInt16BE(at + 2)) {
    found.push(jpeg.subarray(at, at + 2 + jpeg.readUInt16BE(at + 2)));
  }
  return found;
}

/** Where MPF says the gain map starts, and the primary image's length. */
function mpfIndex(jpeg: Buffer): { primaryLength: number; gainMapAt: number } {
  const tiff = jpeg.indexOf("MPF\0") + 4;
  const little = jpeg.toString("latin1", tiff, tiff + 2) === "II";
  const u16 = (at: number) => (little ? jpeg.readUInt16LE(at) : jpeg.readUInt16BE(at));
  const u32 = (at: number) => (little ? jpeg.readUInt32LE(at) : jpeg.readUInt32BE(at));
  const ifd = tiff + u32(tiff + 4);
  const entry = Array.from({ length: u16(ifd) }, (_, k) => ifd + 2 + k * 12).find((at) => u16(at) === 0xb002)!;
  const images = tiff + u32(entry + 8);
  return { primaryLength: u32(images + 4), gainMapAt: tiff + u32(images + 16 + 8) };
}

/** Stand-ins for the font and images, which aren't in this repository. */
function watermarkAssets(): string {
  const assets = file("assets");
  mkdirSync(join(assets, "fonts"), { recursive: true });
  mkdirSync(join(assets, "images"), { recursive: true });
  const font = execFileSync("fc-match", ["-f", "%{file}", "sans:bold"]).toString();
  copyFileSync(font, join(assets, "fonts/Satoshi-Bold.otf"));
  ffmpeg("-f", "lavfi", "-i", "color=0xF4F0E8:s=1200x286", "-frames:v", "1", join(assets, "images/logo-on-dark.png"));
  ffmpeg("-f", "lavfi", "-i", "color=0xFFD66E:s=64x64", "-frames:v", "1", join(assets, "images/label-warning.png"));
  return assets;
}

it("draws the watermark on a photo and changes nothing else", async () => {
  const photo = posted();
  ffmpeg("-f", "lavfi", "-i", "color=red:s=96x96", "-frames:v", "1", file("avatar.png"));
  const avatar = readFileSync(file("avatar.png"));
  const request: WatermarkRequest = {
    username: "@river.walks",
    label: "photo",
    qrUrl: "https://realreel.xyz/user/river.walks/1",
    avatarBytes: avatar.length,
  };
  const { status, result, body } = await post<WatermarkResult>(
    "/watermark-photo",
    Buffer.concat([avatar, photo]),
    request,
  );
  expect(status).toBe(200);
  expect(result).toEqual({ width: 1080, height: 810, bytes: body.length });

  // The metadata is kept but for the manifest, which the signer replaces.
  const app = (jpeg: Buffer) =>
    headerSegments(jpeg).filter((s) => s[1]! >= 0xe0 && s[1]! <= 0xef && !s.includes("MPF\0"));
  expect(app(body)).toEqual(app(photo).filter((s) => s[1] !== 0xeb));
  expect(app(photo).some((s) => s[1] === 0xeb)).toBe(true);

  // The gain map is the same, and MPF still finds it.
  const before = mpfIndex(photo);
  const after = mpfIndex(body);
  expect(body.subarray(after.gainMapAt).equals(photo.subarray(before.gainMapAt))).toBe(true);
  expect(after.primaryLength).toBe(after.gainMapAt);

  // Between the label chip at the top and the badge and QR code at the
  // bottom, the picture is the same.
  const row = 1080 * 3;
  const [was, is] = [photo, body].map((jpeg) => {
    const ppm = execFileSync("djpeg", ["-ppm"], { input: jpeg, maxBuffer: 16 * 1024 * 1024 });
    return ppm.subarray(ppm.length - 810 * row);
  });
  expect(is.subarray(100 * row, 640 * row).equals(was.subarray(100 * row, 640 * row))).toBe(true);
  expect(is.subarray(700 * row, 780 * row).equals(was.subarray(700 * row, 780 * row))).toBe(false);
});

it("refuses a photo that isn't a JPEG", async () => {
  const request: WatermarkRequest = { username: "@river.walks", label: null, qrUrl: null, avatarBytes: 0 };
  const { status } = await post("/watermark-photo", Buffer.from("not a photo"), request);
  expect(status).toBe(422);
});

/** An HLG video as a phone posts it, its location and date in `udta`. */
function postedVideo(name: string, size = "640x360"): Buffer {
  ffmpeg(
    ...["-f", "lavfi", "-i", `color=black:s=${size}:r=30,format=yuv420p10le,${hlg}`],
    ...["-f", "lavfi", "-i", "sine", "-t", "1", "-c:a", "aac"],
    ...["-c:v", "libx265", "-preset", "ultrafast", "-x265-params", "log-level=error", "-tag:v", "hvc1"],
    ...["-metadata", "location=+40.6892-074.0445/", "-metadata", "date=2026-12-17"],
    ...["-metadata", "creation_time=2026-12-17T10:00:00Z", file(name)],
  );
  return readFileSync(file(name));
}

const videoRequest: WatermarkRequest = {
  username: "@river.walks",
  label: "video",
  qrUrl: "https://realreel.xyz/user/river.walks/1",
  avatarBytes: 0,
};

it("draws the watermark on an HDR video and keeps its sound and metadata", async () => {
  const video = postedVideo("posted.mov");
  const session = connect(url);
  const stream = session.request({
    ...{ ":method": "POST", ":path": "/watermark-video", "x-request": encodeHeader(videoRequest) },
  });
  stream.end(video);
  const chunks: Buffer[] = [];
  for await (const chunk of stream) chunks.push(chunk as Buffer);
  session.close();

  let body = Buffer.concat(chunks);
  const lines: WatermarkProgress[] = [];
  while (!lines.some((line) => "result" in line)) {
    const end = body.indexOf("\n");
    lines.push(JSON.parse(body.subarray(0, end).toString()) as WatermarkProgress);
    body = body.subarray(end + 1);
  }
  const { result } = lines.pop() as { result: { videoBytes: number; thumbnailBytes: number } };
  expect(result).toEqual({ width: 640, height: 360, videoBytes: result.videoBytes, thumbnailBytes: body.length - result.videoBytes });
  expect(lines.length).toBeGreaterThan(0);

  const copy = body.subarray(0, result.videoBytes);
  writeFileSync(file("copy.mp4"), copy);
  writeFileSync(file("copy.jpg"), body.subarray(result.videoBytes));
  expect(probe(file("copy.jpg")).streams).toMatchObject([{ width: 256, height: 144 }]);
  expect(probe(file("copy.mp4")).streams).toMatchObject([
    { codec_tag_string: "hvc1", pix_fmt: "yuv420p10le", color_range: "tv", color_transfer: "arib-std-b67" },
    { codec_name: "aac" },
  ]);

  // The same metadata, nothing lost or added, and the same sound.
  const metadata = (mp4: Buffer) =>
    boxes(child(mp4, "moov")!).filter((b) => b.type === "udta" || b.type === "meta").map((b) => b.bytes);
  expect(metadata(video)).toHaveLength(1);
  expect(video.includes("\xa9xyz", 0, "latin1")).toBe(true);
  expect(metadata(copy)).toEqual(metadata(video));
  expect(child(copy, "moov")!.includes("Lavc libx265")).toBe(false);
  // Captured then, modified now.
  const [created, modified] = [4, 8].map((at) => child(child(copy, "moov")!, "mvhd")!.readUInt32BE(at) - 2_082_844_800);
  expect(created).toBe(Date.parse("2026-12-17T10:00:00Z") / 1000);
  expect(Math.abs(modified! - Date.now() / 1000)).toBeLessThan(60);
  const sound = (name: string) => ffmpeg("-i", file(name), "-map", "0:a", "-f", "md5", "-").toString();
  expect(sound("copy.mp4")).toBe(sound("posted.mov"));

  // The edge of the QR tile is off-white: at the level of SDR white, about 73%
  // of the HLG signal. Unconverted it would be 95%, several times as bright.
  const edge = ffmpeg(
    ...["-i", file("copy.mp4"), "-frames:v", "1", "-vf", "extractplanes=y,crop=30:2:588:297,scale=1:1:flags=area"],
    ...["-f", "rawvideo", "-pix_fmt", "gray10le", "-"],
  );
  expect((edge.readUInt16LE(0) - 64) / 876).toBeCloseTo(0.73, 1);
});

it("stops FFmpeg when the caller leaves", async () => {
  postedVideo("second.mov", "1920x1080");
  ffmpeg("-stream_loop", "59", "-i", file("second.mov"), "-c", "copy", file("long.mov"));
  const video = readFileSync(file("long.mov"));
  const encoding = () =>
    execFileSync("ps", ["-A", "-o", "ppid=,args="])
      .toString()
      .split("\n")
      .some((line) => line.trim().startsWith(`${process.pid} `) && line.includes("drawn.mp4"));
  const session = connect(url);
  const stream = session.request({
    ...{ ":method": "POST", ":path": "/watermark-video", "x-request": encodeHeader(videoRequest) },
  });
  stream.end(video);
  await new Promise((resolve) => stream.once("data", resolve));
  expect(encoding()).toBe(true);
  stream.close();
  await vi.waitFor(() => expect(encoding()).toBe(false), { timeout: 1000 });
  session.close();
});
