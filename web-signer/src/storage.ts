// Reads originals and writes signed uploads through signed storage URLs the
// calling edge function creates. This service holds no storage credential.

import { createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import * as Sentry from "@sentry/node";
import type { Config } from "./config.js";
import { SignerError } from "./errors.js";

// `<bucket>/<user>/<file>`. Percent-encoding is refused with everything else.
const object = (extensions: string) => `([A-Za-z0-9_-]+/[A-Za-z0-9_-]+\\.(?:${extensions}))`;
const ORIGINALS = "/storage/v1/object/sign/web-originals/";
const PATHS = {
  photo: new RegExp(`^${ORIGINALS}${object("jpg")}$`),
  video: new RegExp(`^${ORIGINALS}${object("mp4|mov")}$`),
  output: new RegExp(`^/storage/v1/object/upload/sign/media/${object("jpg|mp4")}$`),
  // What a video job tells the browser: its result, and stills to trim by.
  report: new RegExp(`^/storage/v1/object/upload/sign/web-originals/${object("jpg|json")}$`),
};

export interface StorageObject {
  url: URL;
  /** Path within the bucket. */
  path: string;
}

/** Parse a signed URL, refusing any that isn't a storage object of this kind. */
export function parseStorageUrl(
  raw: string,
  kind: keyof typeof PATHS,
  config: Pick<Config, "assetStorageHostAllowlist" | "isProduction">,
): StorageObject {
  const url = URL.canParse(raw) ? new URL(raw) : null;
  const path = url?.pathname.match(PATHS[kind])?.[1];
  const allowed =
    url !== null &&
    (url.protocol === "https:" || (url.protocol === "http:" && !config.isProduction)) &&
    url.username === "" &&
    url.password === "" &&
    config.assetStorageHostAllowlist.has(url.host);
  if (!allowed || !path) {
    Sentry.captureMessage("ssrf_attempt", {
      level: "error",
      tags: { kind, urlHost: url?.host ?? "(unparseable)" },
    });
    throw new SignerError("BAD_REQUEST", `${kind} is not an allowed storage URL`, 400);
  }
  return { url, path };
}

/** 30 seconds, and more for what can't be moved in that time. */
const transferTimeout = (bytes: number, bytesPerMs: number) =>
  AbortSignal.timeout(Math.ceil(30_000 + bytes / bytesPerMs));

async function* readOriginal({ url }: StorageObject, maxBytes: number): AsyncGenerator<Uint8Array> {
  const tooLarge = () => new SignerError("STORAGE_FETCH_FAILED", `original exceeds ${maxBytes} bytes`);
  try {
    const response = await fetch(url, {
      redirect: "error",
      signal: transferTimeout(maxBytes, 10_000),
    });
    if (!response.ok || !response.body) {
      throw new SignerError("STORAGE_FETCH_FAILED", `storage GET returned ${response.status}`, 502);
    }
    if (Number(response.headers.get("content-length")) > maxBytes) throw tooLarge();
    // Counted as it arrives: the header is only a claim.
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.byteLength;
      if (size > maxBytes) throw tooLarge();
      yield chunk;
    }
  } catch (e) {
    if (e instanceof SignerError) throw e;
    Sentry.captureException(e, { tags: { stage: "storage_fetch" } });
    throw new SignerError("STORAGE_FETCH_FAILED", "storage GET failed", 502, { cause: e });
  }
}

export async function downloadOriginal(original: StorageObject, maxBytes: number): Promise<Buffer> {
  const chunks: Uint8Array[] = [];
  for await (const chunk of readOriginal(original, maxBytes)) chunks.push(chunk);
  return Buffer.concat(chunks);
}

export function saveOriginal(original: StorageObject, maxBytes: number, path: string): Promise<void> {
  return pipeline(readOriginal(original, maxBytes), createWriteStream(path));
}

export async function uploadOutput(
  { url }: StorageObject,
  body: Buffer,
  contentType: string,
): Promise<void> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: "PUT",
      redirect: "error",
      headers: { "content-type": contentType, "cache-control": "max-age=3600" },
      body: new Uint8Array(body.buffer as ArrayBuffer, body.byteOffset, body.length),
      signal: transferTimeout(body.length, 1_000),
    });
  } catch (e) {
    Sentry.captureException(e, { tags: { stage: "storage_upload" } });
    throw new SignerError("STORAGE_UPLOAD_FAILED", "storage PUT failed", 502, { cause: e });
  }
  if (!response.ok) {
    throw new SignerError("STORAGE_UPLOAD_FAILED", `storage PUT returned ${response.status}`, 502);
  }
}
