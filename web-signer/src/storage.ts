// Reads originals and writes signed uploads through signed storage URLs the
// calling edge function creates. This service holds no storage credential.

import * as Sentry from "@sentry/node";
import type { Config } from "./config.js";
import { SignerError } from "./errors.js";

const TRANSFER_TIMEOUT_MS = 30_000;

// `<bucket>/<user>/<file>`. Percent-encoding is refused with everything else.
const OBJECT = "([A-Za-z0-9_-]+/[A-Za-z0-9_-]+\\.[a-z0-9]+)";
const PATHS = {
  original: new RegExp(`^/storage/v1/object/sign/web-originals/${OBJECT}$`),
  output: new RegExp(`^/storage/v1/object/upload/sign/media/${OBJECT}$`),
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

export async function downloadOriginal({ url }: StorageObject, maxBytes: number): Promise<Buffer> {
  const tooLarge = () => new SignerError("STORAGE_FETCH_FAILED", `original exceeds ${maxBytes} bytes`);
  try {
    const response = await fetch(url, {
      redirect: "error",
      signal: AbortSignal.timeout(TRANSFER_TIMEOUT_MS),
    });
    if (!response.ok || !response.body) {
      throw new SignerError("STORAGE_FETCH_FAILED", `storage GET returned ${response.status}`, 502);
    }
    if (Number(response.headers.get("content-length")) > maxBytes) throw tooLarge();
    // Counted as it arrives: the header is only a claim.
    const chunks: Uint8Array[] = [];
    let size = 0;
    for await (const chunk of response.body) {
      size += chunk.byteLength;
      if (size > maxBytes) throw tooLarge();
      chunks.push(chunk);
    }
    return Buffer.concat(chunks);
  } catch (e) {
    if (e instanceof SignerError) throw e;
    Sentry.captureException(e, { tags: { stage: "storage_fetch" } });
    throw new SignerError("STORAGE_FETCH_FAILED", "storage GET failed", 502, { cause: e });
  }
}

export async function uploadOutput({ url }: StorageObject, jpeg: Buffer): Promise<void> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: "PUT",
      redirect: "error",
      headers: { "content-type": "image/jpeg", "cache-control": "max-age=3600" },
      body: new Uint8Array(jpeg),
      signal: AbortSignal.timeout(TRANSFER_TIMEOUT_MS),
    });
  } catch (e) {
    Sentry.captureException(e, { tags: { stage: "storage_upload" } });
    throw new SignerError("STORAGE_UPLOAD_FAILED", "storage PUT failed", 502, { cause: e });
  }
  if (!response.ok) {
    throw new SignerError("STORAGE_UPLOAD_FAILED", `storage PUT returned ${response.status}`, 502);
  }
}
