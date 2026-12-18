// Runs FFmpeg to the same rules as the app's video processor
// (expo-video-processor): at most 1080 px high and never enlarged, rotation
// baked into the pixels, 5 Mbps, audio copied. Two differences from the iPhone:
// the source's frame rate is kept, and HDR stays HDR, as it does from a Pixel.

import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import type { StillsResult, TranscodeRequest, TranscodeResult } from "./protocol.js";

const run = promisify(execFile);

const MAX_HEIGHT = 1080;
const TIMEOUT_MS = 12 * 60_000;

/** For HDR. In a container x265 can't count the CPUs, and without a count it
 * runs with no thread pool. */
export const HEVC = [
  ...["-c:v", "libx265", "-tag:v", "hvc1"],
  ...["-x265-params", `log-level=error:pools=${availableParallelism()}`],
];

const MIN_STILLS = 12;
const MAX_STILLS = 60;
const STILLS_PER_ROW = 10;
const STILL_MAX_SIDE = 480;

// The file comes from a stranger: one demuxer, the decoders phones need, local
// files only, and no frame larger than 8K.
const PICTURE_CODECS = ["h264", "hevc"];
export const UNTRUSTED_INPUT = [
  ...["-protocol_whitelist", "file"],
  ...["-codec_whitelist", [...PICTURE_CODECS, "aac"].join()],
  ...["-max_pixels", String(8192 * 4352)],
  ...["-f", "mov"],
];

/** The video can't be turned into a post. The same file fails the same way. */
export class UnsupportedVideo extends Error {}

/** Leaves out the command line, which Node puts in its own error: the tags in it
 * can hold a location. */
class ToolFailure extends Error {
  constructor(
    name: string,
    /** Null when it was killed or couldn't be started. */
    readonly exitCode: number | null,
    reason: string,
  ) {
    super(`${name}: ${reason}`);
  }
}

export async function tool(
  name: "ffmpeg" | "ffprobe",
  args: string[],
  signal: AbortSignal,
  onOutput?: (text: string) => void,
): Promise<string> {
  let kill = () => {};
  try {
    const running = run(name, ["-v", "error", ...args], {
      signal,
      timeout: TIMEOUT_MS,
      killSignal: "SIGKILL",
      maxBuffer: 8 * 1024 * 1024,
    });
    // An abort sends SIGTERM whatever killSignal says, and FFmpeg then finishes
    // the frames it holds.
    kill = () => void running.child.kill("SIGKILL");
    signal.addEventListener("abort", kill, { once: true });
    if (onOutput) running.child.stdout?.on("data", onOutput);
    return (await running).stdout;
  } catch (e) {
    const { code, killed, stderr } = e as { code?: unknown; killed?: boolean; stderr?: string };
    if (typeof code === "number") throw new ToolFailure(name, code, stderr?.trim().slice(-500) ?? "");
    throw new ToolFailure(name, null, killed ? "stopped" : String(code ?? "crashed"));
  } finally {
    signal.removeEventListener("abort", kill);
  }
}

/** FFmpeg doesn't read the exponent JavaScript writes very small numbers with. */
const seconds = (value: number) => value.toFixed(6);

interface Stream {
  index: number;
  codec_type?: string;
  codec_name?: string;
  color_transfer?: string;
  color_space?: string;
  time_base: string;
  width?: number;
  height?: number;
  side_data_list?: { rotation?: number }[];
}

export interface Source {
  path: string;
  video: number;
  audio: number | null;
  /** As displayed. */
  width: number;
  height: number;
  duration: number;
  hdr: boolean;
  /** FFmpeg's names for its transfer curve and color matrix. */
  transfer: string | undefined;
  matrix: string | undefined;
  /** The unit of its frame times, as an FFmpeg option: "1:90000". */
  timeBase: string;
  /** The container's own date, ISO 8601. */
  creationTime: string | null;
}

export async function probe(path: string, signal: AbortSignal): Promise<Source> {
  const out = await tool(
    "ffprobe",
    [...UNTRUSTED_INPUT, "-of", "json", "-show_streams", "-show_format", path],
    signal,
  ).catch((e: ToolFailure) => {
    // Its verdict on the file. A later step that fails is this service's fault.
    throw e.exitCode === null ? e : new UnsupportedVideo(e.message);
  });
  const { streams = [], format } = JSON.parse(out) as {
    streams?: Stream[];
    format?: { duration?: string; tags?: { creation_time?: string } };
  };
  const video = streams.find((s) => s.codec_type === "video");
  const duration = Number(format?.duration);
  if (!video?.width || !video.height || !(duration > 0)) {
    throw new UnsupportedVideo("no readable video track");
  }
  if (!PICTURE_CODECS.includes(video.codec_name ?? "")) {
    throw new UnsupportedVideo(`the picture is ${video.codec_name}`);
  }
  // An iPhone can record a second, spatial track that browsers can't play.
  const sound = streams.filter((s) => s.codec_type === "audio");
  const audio = sound.find((s) => s.codec_name === "aac");
  if (sound.length > 0 && !audio) throw new UnsupportedVideo("the sound is not AAC");

  const rotation = video.side_data_list?.find((d) => d.rotation !== undefined)?.rotation ?? 0;
  const turned = Math.abs(Math.round(rotation)) % 180 === 90;
  return {
    path,
    video: video.index,
    audio: audio?.index ?? null,
    width: turned ? video.height : video.width,
    height: turned ? video.width : video.height,
    duration,
    hdr: ["arib-std-b67", "smpte2084"].includes(video.color_transfer ?? ""),
    transfer: video.color_transfer,
    matrix: video.color_space,
    timeBase: video.time_base.replace("/", ":"),
    creationTime: format?.tags?.creation_time ?? null,
  };
}

const TURNS = { 0: [], 90: ["transpose=clock"], 180: ["hflip", "vflip"], 270: ["transpose=cclock"] };

// JPEG has no HDR, so stills are brought down to SDR.
const TO_SDR = [
  "zscale=transfer=linear:npl=203",
  "format=gbrpf32le",
  "zscale=primaries=bt709",
  "tonemap=mobius:desat=0",
  "zscale=transfer=bt709:matrix=bt709",
];
/** JPEG has its own color matrix, and nothing in the file to say otherwise. */
const TO_JPEG = ["scale=out_color_matrix=bt601:out_range=pc", "format=yuvj420p"];

/** The frame shown at `time`, or the first when there is none that late. */
export async function extractFrame(
  source: Source,
  time: number,
  filters: string[],
  jpeg: string,
  signal: AbortSignal,
): Promise<void> {
  for (const at of [time, 0]) {
    await tool(
      "ffmpeg",
      [
        ...["-y", ...UNTRUSTED_INPUT, "-ss", seconds(at), "-i", source.path],
        ...["-map", `0:${source.video}`, "-frames:v", "1"],
        ...["-vf", [...filters, ...(source.hdr ? TO_SDR : []), ...TO_JPEG].join(",")],
        ...["-map_metadata", "-1", "-q:v", "2", jpeg],
      ],
      signal,
    );
    if (existsSync(jpeg)) return;
  }
  throw new UnsupportedVideo("no frame could be read");
}

export async function transcode(
  input: string,
  { clip, rotation, cover, creationTime, tags }: TranscodeRequest,
  dir: string,
  signal: AbortSignal,
): Promise<{ video: string; cover: string; result: Omit<TranscodeResult, "videoBytes" | "coverBytes"> }> {
  const source = await probe(input, signal);
  const sideways = rotation === 90 || rotation === 270;
  const [fullWidth, fullHeight] = sideways
    ? [source.height, source.width]
    : [source.width, source.height];
  // Rounded down to even, as on the iPhone: 1080x1920 becomes 606x1080.
  const scale = Math.min(1, MAX_HEIGHT / fullHeight);
  const width = Math.floor(fullWidth * scale) & ~1;
  const height = Math.floor(fullHeight * scale) & ~1;

  const start = clip?.start ?? 0;
  const metadata = { ...(creationTime ? { creation_time: creationTime } : {}), ...tags };
  const output = join(dir, "clip.mp4");
  await tool(
    "ffmpeg",
    [
      ...["-y", ...UNTRUSTED_INPUT],
      ...(clip ? ["-ss", seconds(start), "-t", seconds(clip.end - start)] : []),
      ...["-i", input, "-map", `0:${source.video}`],
      // Without copypriorss, the file keeps sound from before the cut, hidden.
      ...(source.audio === null
        ? []
        : ["-map", `0:${source.audio}`, "-c:a", "copy", "-copypriorss:a", "0"]),
      ...["-vf", [...TURNS[rotation], `scale=${width}:${height}`, "setsar=1"].join(",")],
      // Keeps each frame's own time: phones don't record at a constant rate.
      ...["-fps_mode", "vfr", "-enc_time_base", "-1"],
      ...(source.hdr
        ? [...HEVC, "-preset", "fast", "-pix_fmt", "yuv420p10le"]
        : ["-c:v", "libx264", "-preset", "medium", "-pix_fmt", "yuv420p"]),
      ...["-b:v", "5M", "-maxrate", "10M", "-bufsize", "10M"],
      ...["-map_metadata", "-1", "-map_chapters", "-1", "-bitexact"],
      ...Object.entries(metadata).flatMap(([key, value]) => ["-metadata", `${key}=${value}`]),
      ...["-movflags", "+faststart+use_metadata_tags", output],
    ],
    signal,
  );

  const made = await probe(output, signal);
  const offset = Math.max(0, Math.min(cover - start, made.duration - 0.1));
  const jpeg = join(dir, "cover.jpg");
  await extractFrame(made, offset, [], jpeg, signal);
  return {
    video: output,
    cover: jpeg,
    result: {
      width: made.width,
      height: made.height,
      duration: made.duration,
      resized: made.width !== fullWidth || made.height !== fullHeight,
    },
  };
}

/** For a browser that can't play the video: pictures through all of it. */
export async function stills(
  input: string,
  dir: string,
  signal: AbortSignal,
): Promise<{ sheet: string; result: Omit<StillsResult, "sheetBytes"> }> {
  const source = await probe(input, signal);
  // One a second for a minute of video.
  const count = Math.min(MAX_STILLS, Math.max(MIN_STILLS, Math.ceil(source.duration)));
  const step = source.duration / count;
  const fit = `scale=w=${STILL_MAX_SIDE}:h=${STILL_MAX_SIDE}:force_original_aspect_ratio=decrease:force_divisible_by=2`;

  const name = (i: number | string) => join(dir, `still-${i}.jpg`);
  const queue = Array.from({ length: count }, (_, i) => i);
  await Promise.all(
    Array.from({ length: 4 }, async () => {
      for (let i = queue.shift(); i !== undefined; i = queue.shift()) {
        await extractFrame(source, i * step, [fit], name(i), signal);
      }
    }),
  );
  const columns = Math.min(STILLS_PER_ROW, count);
  const rows = Math.ceil(count / columns);
  const sheet = join(dir, "stills.jpg");
  await tool(
    "ffmpeg",
    ["-y", "-i", name("%d"), "-vf", `tile=${columns}x${rows}`, "-frames:v", "1", "-q:v", "4", sheet],
    signal,
  );
  return { sheet, result: { count, columns, rows, step } };
}
