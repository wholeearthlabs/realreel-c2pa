// What the web-signer and this service send each other.
//
//   POST /transcode        x-request: TranscodeRequest, body: a video
//                          → x-result: TranscodeResult, body: the MP4, then the JPEG
//   POST /stills           body: a video
//                          → x-result: StillsResult, body: one JPEG of all the stills
//   POST /watermark-photo  x-request: WatermarkRequest, body: the avatar, then a
//                          posted JPEG → x-result: WatermarkResult, body: the JPEG
//   POST /watermark-video  x-request: WatermarkRequest, body: the avatar, then a
//                          posted MP4 → body: lines of JSON (WatermarkProgress),
//                          the last with the result, then the MP4 and the JPEG
//
// A caller that closes its request stops the work.
// A refusal is 422 and any other failure 500, with the reason in x-result.
// Requests travel in a header because a URL ends up in request logs, and the
// tags can hold a location.

export interface TranscodeRequest {
  /** Seconds into the source. Null keeps all of it. */
  clip: { start: number; end: number } | null;
  /** Clockwise. */
  rotation: 0 | 90 | 180 | 270;
  /** The cover frame, in seconds into the source. */
  cover: number;
  /** When it was captured, ISO 8601. */
  creationTime: string | null;
  /** QuickTime metadata to write. Nothing is carried over from the source. */
  tags: Record<string, string>;
}

export interface TranscodeResult {
  width: number;
  height: number;
  /** Seconds. */
  duration: number;
  /** Whether the picture was scaled, not only turned. */
  resized: boolean;
  videoBytes: number;
  coverBytes: number;
}

/** Stills at even steps from the first frame, left to right, top to bottom. */
export interface StillsResult {
  count: number;
  columns: number;
  rows: number;
  /** Seconds between stills. */
  step: number;
  sheetBytes: number;
}

/** A shared copy's watermark (watermark.ts). */
export interface WatermarkRequest {
  /** "@name". */
  username: string;
  /** The post's "Photo of a photo" or "Video of a video" label, if it has one. */
  label: "photo" | "video" | null;
  /** The post's link, for the QR tile. Null leaves the tile off. */
  qrUrl: string | null;
  /** How many leading bytes of the body are the avatar. 0 draws the initial. */
  avatarBytes: number;
}

export interface WatermarkResult {
  width: number;
  height: number;
  bytes: number;
}

export interface VideoWatermarkResult {
  width: number;
  height: number;
  videoBytes: number;
  /** A small frame of the copy, for its manifest. */
  thumbnailBytes: number;
}

/** Progress is the part of the video encoded, 0 to 1. A failure after the
 * first line ends the answer before the result. */
export type WatermarkProgress = { progress: number } | { result: VideoWatermarkResult };

export interface Failure {
  error: string;
}

export const encodeHeader = (value: object): string =>
  Buffer.from(JSON.stringify(value)).toString("base64url");

export const decodeHeader = <T>(value: unknown): T =>
  JSON.parse(Buffer.from(String(value), "base64url").toString()) as T;
