// Calls the transcoder, which runs FFmpeg apart from the signing key. HTTP/2,
// because Cloud Run limits an HTTP/1 request to 32 MiB.

import { createReadStream } from "node:fs";
import { connect, type IncomingHttpHeaders } from "node:http2";
import { pipeline } from "node:stream/promises";
import {
  decodeHeader,
  encodeHeader,
  type Failure,
  type StillsResult,
  type TranscodeRequest,
  type TranscodeResult,
} from "@realreel/transcoder/protocol";
import { SignerError } from "./errors.js";

/** Above any clip that config.ts allows. */
const MAX_RESPONSE_BYTES = 256 * 1024 * 1024;

async function call<T>(
  url: string,
  path: string,
  video: string,
  signal: AbortSignal,
  request?: object,
): Promise<{ result: T; body: Buffer }> {
  const session = connect(url);
  try {
    const stream = session.request(
      {
        ":method": "POST",
        ":path": path,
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
    const [response] = await Promise.all([headers, pipeline(createReadStream(video), stream)]);
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of stream as AsyncIterable<Buffer>) {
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
    return { result: decodeHeader<T>(response["x-result"]), body: Buffer.concat(chunks) };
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
  url: string,
  video: string,
  request: TranscodeRequest,
  signal: AbortSignal,
): Promise<Clip> {
  const { result, body } = await call<TranscodeResult>(url, "/transcode", video, signal, request);
  assertWhole(body, result.videoBytes + result.coverBytes);
  return {
    ...result,
    video: body.subarray(0, result.videoBytes),
    cover: body.subarray(result.videoBytes),
  };
}

export type Stills = Omit<StillsResult, "sheetBytes">;

export async function makeStills(
  url: string,
  video: string,
  signal: AbortSignal,
): Promise<{ sheet: Buffer; stills: Stills }> {
  const { result, body } = await call<StillsResult>(url, "/stills", video, signal);
  const { sheetBytes, ...stills } = result;
  assertWhole(body, sheetBytes);
  return { sheet: body, stills };
}
