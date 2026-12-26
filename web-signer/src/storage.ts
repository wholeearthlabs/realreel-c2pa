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
  // What a video job tells the browser: its result, and stills to trim by.
  report: new RegExp(`^/storage/v1/object/upload/sign/web-originals/${object("jpg|json")}$`),
  // A post's photo, video or video poster, and a profile picture, in the public bucket.
  post: new RegExp(`^/storage/v1/object/public/media/${object("jpg|mp4")}$`),
  avatar: new RegExp(`^/storage/v1/object/public/media/${object("jpg|jpeg|png|webp")}$`),
};
/** A signed upload, to a bucket the deployment names (OUTPUT_BUCKETS). */
const outputPath = (buckets: ReadonlySet<string>) =>
  new RegExp(`^/storage/v1/object/upload/sign/(?:${[...buckets].join("|")})/${object("jpg|mp4")}$`);

export interface StorageObject {
  url: URL;
  /** Path within the bucket. */
  path: string;
}

/** Parse a storage URL, refusing any that isn't a storage object of this kind. */
export function parseStorageUrl(
  raw: string,
  kind: keyof typeof PATHS | "output",
  config: Pick<Config, "assetStorageHostAllowlist" | "isProduction" | "outputBuckets">,
): StorageObject {
  const url = URL.canParse(raw) ? new URL(raw) : null;
  const pattern = kind === "output" ? outputPath(config.outputBuckets) : PATHS[kind];
  const path = url?.pathname.match(pattern)?.[1];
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

async function* readOriginal(
  { url }: StorageObject,
  maxBytes: number,
  signal: AbortSignal,
): AsyncGenerator<Uint8Array> {
  const tooLarge = () => new SignerError("STORAGE_FETCH_FAILED", `original exceeds ${maxBytes} bytes`);
  try {
    const response = await fetch(url, { redirect: "error", signal });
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
  const signal = transferTimeout(maxBytes, 10_000);
  for await (const chunk of readOriginal(original, maxBytes, signal)) chunks.push(chunk);
  return Buffer.concat(chunks);
}

export function saveOriginal(
  original: StorageObject,
  maxBytes: number,
  path: string,
  signal: AbortSignal,
): Promise<void> {
  return pipeline(readOriginal(original, maxBytes, signal), createWriteStream(path));
}

/** Throws if the original has been deleted since it was read. */
export async function assertStillStored({ url }: StorageObject, signal: AbortSignal): Promise<void> {
  const response = await send(url, { headers: { range: "bytes=0-0" }, signal }, "storage_fetch");
  await response.body?.cancel();
  if (!response.ok) {
    throw new SignerError("STORAGE_FETCH_FAILED", `the original is gone (${response.status})`, 502);
  }
}

export async function uploadOutput(
  output: StorageObject,
  body: Buffer,
  contentType: string,
): Promise<void> {
  const response = await put(output, body, contentType);
  if (!response.ok) throw refused(response);
}

/** For work that can run twice: a file that is already there counts as stored. */
export async function storeOnce(
  output: StorageObject,
  body: Buffer,
  contentType: string,
  signal?: AbortSignal,
): Promise<void> {
  const response = await put(output, body, contentType, signal);
  if (response.ok) return;
  // Storage answers 400 and puts the real status in the body.
  const answer = (await response.json().catch(() => null)) as { statusCode?: string } | null;
  if (answer?.statusCode !== "409") throw refused(response);
}

const refused = ({ status }: Response) =>
  new SignerError("STORAGE_UPLOAD_FAILED", `storage PUT returned ${status}`, 502);

function put(
  { url }: StorageObject,
  body: Buffer,
  contentType: string,
  signal?: AbortSignal,
): Promise<Response> {
  const timeout = transferTimeout(body.length, 1_000);
  const init = {
    method: "PUT",
    headers: { "content-type": contentType, "cache-control": "max-age=3600" },
    body: new Uint8Array(body.buffer as ArrayBuffer, body.byteOffset, body.length),
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
  };
  return send(url, init, "storage_upload");
}

/** Storage's answer, whatever it says. Throws when there is none. */
async function send(
  url: URL,
  init: RequestInit,
  stage: "storage_fetch" | "storage_upload",
): Promise<Response> {
  try {
    return await fetch(url, { ...init, redirect: "error" });
  } catch (e) {
    Sentry.captureException(e, { tags: { stage } });
    const [code, verb] =
      stage === "storage_fetch"
        ? (["STORAGE_FETCH_FAILED", "GET"] as const)
        : (["STORAGE_UPLOAD_FAILED", "PUT"] as const);
    throw new SignerError(code, `storage ${verb} failed`, 502, { cause: e });
  }
}
