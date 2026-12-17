import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { connect, type Http2Server } from "node:http2";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, expect, it } from "vitest";
import {
  decodeHeader,
  encodeHeader,
  type StillsResult,
  type TranscodeRequest,
  type TranscodeResult,
} from "../src/protocol.js";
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

it("keeps HDR", async () => {
  const hlg = "setparams=color_primaries=bt2020:color_trc=arib-std-b67:colorspace=bt2020nc";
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
