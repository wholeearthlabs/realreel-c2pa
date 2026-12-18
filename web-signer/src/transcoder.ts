// Calls the transcoder, which runs FFmpeg apart from the signing key. HTTP/2,
// because Cloud Run limits an HTTP/1 request to 32 MiB.

import { createReadStream } from "node:fs";
import { connect, type IncomingHttpHeaders } from "node:http2";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import {
  decodeHeader,
  encodeHeader,
  type Failure,
  type StillsResult,
  type TranscodeRequest,
  type TranscodeResult,
  type VideoWatermarkResult,
  type WatermarkRequest,
  type WatermarkResult,
} from "@realreel/transcoder/protocol";
import { SignerError } from "./errors.js";
import type { SignerDeps } from "./signer.js";

type Transcoder = Pick<SignerDeps, "transcoderUrl" | "idToken">;

/** Above any clip that config.ts allows. */
const MAX_RESPONSE_BYTES = 256 * 1024 * 1024;

async function call<T>(
  { transcoderUrl: url, idToken }: Transcoder,
  path: string,
  /** A file's path, or the body's parts. */
  body: string | Buffer[],
  signal: AbortSignal,
  request?: object,
  /** For a route that answers with lines of progress, the last its result. */
  onProgress?: (fraction: number) => void,
): Promise<{ result: T; body: Buffer }> {
  // Cloud Run takes the service's own URL as the audience.
  const token = idToken && (await idToken(new URL(url).origin));
  const session = connect(url);
  try {
    const stream = session.request(
      {
        ":method": "POST",
        ":path": path,
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(request ? { "x-request": encodeHeader(request) } : {}),
      },
      { signal },
    );
    const headers = new Promise<IncomingHttpHeaders & { ":status"?: number }>((resolve, reject) => {
      stream.once("response", resolve);
      stream.once("error", reject);
      session.once("error", reject);
      stream.once("close", () => reject(new Error("the transcoder closed the request")));
    });
    const source = typeof body === "string" ? createReadStream(body) : Readable.from(body);
    const [response] = await Promise.all([headers, pipeline(source, stream)]);
    const chunks: Buffer[] = [];
    let size = 0;
    let result = response["x-result"] ? decodeHeader<T>(response["x-result"]) : undefined;
    let lines = Buffer.alloc(0);
    for await (let chunk of stream as AsyncIterable<Buffer>) {
      if (!result) {
        lines = Buffer.concat([lines, chunk]);
        for (let end; !result && (end = lines.indexOf("\n")) >= 0; lines = lines.subarray(end + 1)) {
          const line = JSON.parse(lines.toString("utf8", 0, end)) as { progress: number } | { result: T };
          if ("result" in line) result = line.result;
          else onProgress?.(line.progress);
        }
        if (!result) continue;
        chunk = lines;
      }
      size += chunk.length;
      if (size > MAX_RESPONSE_BYTES) throw new Error("the transcoder's answer is too large");
      chunks.push(chunk);
    }
    const status = response[":status"];
    if (status !== 200) {
      const error = response["x-result"] ? decodeHeader<Failure>(response["x-result"]).error : "";
      if (status === 422) throw new SignerError("UNSUPPORTED_MEDIA", error);
      throw new Error(`the transcoder returned ${status}: ${error}`);
    }
    if (!result) throw new Error("the transcoder stopped before its result");
    return { result, body: Buffer.concat(chunks) };
  } finally {
    session.destroy();
  }
}

/** HTTP/2 reports a connection lost partway as an ordinary end. */
function assertWhole(body: Buffer, bytes: number): void {
  if (body.length !== bytes) throw new Error("the transcoder's answer was cut short");
}

export interface Clip extends TranscodeResult {
  video: Buffer;
  /** The frame the person chose, as a JPEG. */
  cover: Buffer;
}

export async function makeClip(
  transcoder: Transcoder,
  video: string,
  request: TranscodeRequest,
  signal: AbortSignal,
): Promise<Clip> {
  const { result, body } = await call<TranscodeResult>(transcoder, "/transcode", video, signal, request);
  assertWhole(body, result.videoBytes + result.coverBytes);
  return {
    ...result,
    video: body.subarray(0, result.videoBytes),
    cover: body.subarray(result.videoBytes),
  };
}

export type Stills = Omit<StillsResult, "sheetBytes">;

export async function makeStills(
  transcoder: Transcoder,
  video: string,
  signal: AbortSignal,
): Promise<{ sheet: Buffer; stills: Stills }> {
  const { result, body } = await call<StillsResult>(transcoder, "/stills", video, signal);
  const { sheetBytes, ...stills } = result;
  assertWhole(body, sheetBytes);
  return { sheet: body, stills };
}

/** A post to draw the watermark on. */
export interface Drawing extends Omit<WatermarkRequest, "avatarBytes"> {
  post: Buffer;
  /** Null for the initial. */
  avatar: Buffer | null;
}

const drawingParts = ({ post, avatar, ...request }: Drawing): [Buffer[], WatermarkRequest] => [
  avatar ? [avatar, post] : [post],
  { ...request, avatarBytes: avatar?.length ?? 0 },
];

export async function watermarkPhoto(transcoder: Transcoder, drawing: Drawing, signal: AbortSignal): Promise<Buffer> {
  const [parts, request] = drawingParts(drawing);
  const { result, body } = await call<WatermarkResult>(transcoder, "/watermark-photo", parts, signal, request);
  assertWhole(body, result.bytes);
  return body;
}

/** Also gives a small frame of the copy, for its manifest. */
export async function watermarkVideo(
  transcoder: Transcoder,
  drawing: Drawing,
  signal: AbortSignal,
  onProgress: (fraction: number) => void,
): Promise<{ bytes: Buffer; thumbnail: Buffer }> {
  const [parts, request] = drawingParts(drawing);
  const { result, body } = await call<VideoWatermarkResult>(
    transcoder,
    "/watermark-video",
    parts,
    signal,
    request,
    onProgress,
  );
  assertWhole(body, result.videoBytes + result.thumbnailBytes);
  return { bytes: body.subarray(0, result.videoBytes), thumbnail: body.subarray(result.videoBytes) };
}
