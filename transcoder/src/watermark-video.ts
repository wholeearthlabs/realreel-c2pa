// Puts the watermark on a posted video. The picture has to be re-encoded, in
// the range it has (HDR stays HDR). The sound is copied, and so is all the
// container's metadata.

import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { extractFrame, HEVC, probe, tool, UNTRUSTED_INPUT, type Source } from "./ffmpeg.js";
import { withMetadataOf } from "./mp4-metadata.js";
import type { VideoWatermarkResult, WatermarkRequest } from "./protocol.js";
import { prepareOverlay, type Assets } from "./watermark.js";

const THUMBNAIL_LONG_EDGE = 256;

/** At this quality a copy is about as large as its post. The cap keeps grainy
 * footage from growing. */
const QUALITY = ["-crf", "20", "-maxrate", "8M", "-bufsize", "16M"];

/** SDR white on an HDR screen, in nits (ITU-R BT.2408). */
const SDR_WHITE = 203;

const SCALE_MATRIX: Record<string, string> = { smpte170m: "smpte170m", bt470bg: "bt470", bt2020nc: "bt2020" };

/** Converts the watermark, sRGB with alpha, to the video's color. */
function toColorOf({ hdr, transfer, matrix }: Source): string {
  // Where the video doesn't name its matrix, the watermark doesn't either. From
  // version 7, FFmpeg would convert the whole picture to the one it names.
  const untagged = matrix ? [] : ["setparams=colorspace=unknown"];
  if (!hdr) {
    const to = SCALE_MATRIX[matrix ?? ""] ?? "bt709";
    return [`scale=out_color_matrix=${to}:out_range=tv`, "format=yuva420p", ...untagged].join(",");
  }
  return [
    "format=gbrap",
    `zscale=pin=bt709:tin=iec61966-2-1:min=gbr:rin=full:p=bt2020:t=${transfer}:m=gbr:r=full:npl=${SDR_WHITE}`,
    "format=gbrap10le",
    // At full color resolution: zscale loses half the alpha when it makes 4:2:0.
    "zscale=m=bt2020nc:r=limited",
    "format=yuva444p10le",
    ...untagged,
  ].join(",");
}

/** FFmpeg's `-progress` lines, as the part of `duration` it has reached. */
function progressReader(duration: number, onProgress: (fraction: number) => void) {
  let pending = "";
  return (text: string) => {
    const lines = (pending + text).split("\n");
    pending = lines.pop()!;
    for (const line of lines) {
      const reached = Number(/^out_time_us=(\d+)/.exec(line)?.[1]) / 1e6;
      if (reached >= 0) onProgress(Math.min(1, reached / duration));
    }
  };
}

export async function watermarkVideo(
  post: string,
  avatar: Buffer | null,
  request: Omit<WatermarkRequest, "avatarBytes">,
  assets: Assets,
  dir: string,
  signal: AbortSignal,
  onProgress: (fraction: number) => void,
): Promise<{ video: string; thumbnail: string; result: Omit<VideoWatermarkResult, "videoBytes" | "thumbnailBytes"> }> {
  const source = await probe(post, signal);
  const { width, height, hdr } = source;
  const at = (name: string) => join(dir, name);

  // Drawn once as a clear picture, text included, so one conversion gives all
  // of it the video's color.
  const overlay = await prepareOverlay(request, avatar, source, assets, dir, signal);
  await tool(
    "ffmpeg",
    [
      ...["-y", "-f", "lavfi", "-i", `color=black@0:s=${width}x${height},format=rgba`],
      ...overlay.inputs.flatMap((input) => ["-i", input]),
      ...["-filter_complex", overlay.filterGraph, "-map", "[vout]"],
      ...["-frames:v", "1", "-update", "1", "-pix_fmt", "rgba", at("watermark.png")],
    ],
    signal,
  );

  const picture = hdr ? "yuv420p10le" : "yuv420p";
  await tool(
    "ffmpeg",
    [
      ...["-y", "-progress", "pipe:1", "-nostats"],
      ...[...UNTRUSTED_INPUT, "-i", post, "-i", at("watermark.png")],
      "-filter_complex",
      // FFmpeg turns the picture upright as it reads it.
      `[0:${source.video}]scale=out_range=tv,format=${picture}[picture];` +
        `[1:v]${toColorOf(source)}[watermark];` +
        `[picture][watermark]overlay=format=${hdr ? "yuv420p10" : "yuv420"}[vout]`,
      ...["-map", "[vout]"],
      // Keeps each frame's own time: phones don't record at a constant rate. The
      // unit is named because FFmpeg 5 can't take it from a filtered picture.
      ...["-fps_mode", "vfr", "-enc_time_base", source.timeBase],
      ...(hdr
        ? [...HEVC, "-preset", "veryfast"]
        : ["-c:v", "libx264", "-preset", "faster"]),
      ...["-pix_fmt", picture, ...QUALITY],
      ...(source.audio === null ? [] : ["-map", `0:${source.audio}`, "-c:a", "copy"]),
      // Only the tracks' names and languages, and the date, which is not a tag.
      ...["-map_metadata", "-1", "-map_chapters", "-1", "-bitexact"],
      ...["-map_metadata:s:v:0", `0:s:${source.video}`],
      ...(source.audio === null ? [] : ["-map_metadata:s:a:0", `0:s:${source.audio}`]),
      ...(source.creationTime ? ["-metadata", `creation_time=${source.creationTime}`] : []),
      ...["-movflags", "+faststart", at("drawn.mp4")],
    ],
    signal,
    progressReader(source.duration, onProgress),
  );

  const video = at("copy.mp4");
  await writeFile(video, withMetadataOf(await readFile(post), await readFile(at("drawn.mp4"))));
  const made = await probe(video, signal);
  const fit = `scale=w=${THUMBNAIL_LONG_EDGE}:h=${THUMBNAIL_LONG_EDGE}:force_original_aspect_ratio=decrease:force_divisible_by=2`;
  await extractFrame(made, 0, [fit], at("thumbnail.jpg"), signal);
  return { video, thumbnail: at("thumbnail.jpg"), result: { width: made.width, height: made.height } };
}
