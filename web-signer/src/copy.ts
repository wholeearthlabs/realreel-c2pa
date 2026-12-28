// Shared copies of posts, which the public watermark service asks for. The
// transcoder draws the watermark; this signs the copy as an edit of the posted
// file. A post whose credentials can't be built on gets its copy unsigned.

import { createHmac, timingSafeEqual } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { getActiveManifest } from "@realreel/c2pa-trust-core";
import { diffRemovedMetadata, inventoryJpegMetadata } from "@realreel/c2pa-trust-core/upload";
import {
  identifyTrustSource,
  readOriginalStore,
  readSignatureTime,
  sniffContainer,
  type MediaAsset,
  type TrustConfig,
} from "@realreel/verifier/original";
import * as Sentry from "@sentry/node";
import piexif from "piexifjs";
import type { Config } from "./config.js";
import { SignerError } from "./errors.js";
import { buildCopyManifest } from "./manifest.js";
import { signManifest } from "./sign-manifest.js";
import type { SignerDeps } from "./signer.js";
import { downloadOriginal, parseStorageUrl } from "./storage.js";
import { watermarkPhoto, watermarkVideo } from "./transcoder.js";
import { readVideoMetadata } from "./video-metadata.js";

/** What the app sends the watermark service, from get-watermark-token. */
export interface CopyRequest {
  mediaId: string;
  mediaUrl: string;
  avatarUrl?: string | null;
  username: string;
  /** The post's link, for the QR code. */
  url: string;
  token: string;
  qrEnabled?: boolean;
}

export type Label = "photo" | "video" | null;

const LABELS = new Map<string, Label>([
  ["labeled-photo", "photo"],
  ["labeled-video", "video"],
]);

/**
 * The post's label, if the token get-watermark-token made seals these fields
 * and hasn't expired. Its format: `<HMAC-SHA256 hex>.<expiry ms>`, and
 * `.labeled-photo` or `.labeled-video` for a labeled post. The HMAC covers the
 * JSON array of the fields, the expiry and the label (`""` when there's none).
 */
export function checkToken(request: CopyRequest, key: string, now = Date.now()): { label: Label } {
  const refused = () => new SignerError("UNAUTHORIZED", "invalid or expired token", 401);
  const [signature = "", expiresAt = "", suffix, ...rest] = request.token.split(".");
  const label = suffix === undefined ? null : LABELS.get(suffix);
  if (rest.length > 0 || label === undefined || !/^\d+$/.test(expiresAt) || now > Number(expiresAt)) {
    throw refused();
  }
  const { mediaId, mediaUrl, username, avatarUrl, url } = request;
  const sealed = JSON.stringify([mediaId, mediaUrl, username, avatarUrl ?? "", url, expiresAt, suffix ?? ""]);
  const expected = createHmac("sha256", key).update(sealed).digest();
  const given = Buffer.from(signature, "hex");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) throw refused();
  return { label };
}

/** Before this, devices signed under a root that is no longer trusted. */
const RETIRED_ROOT_UNTIL = new Date("2026-09-21T00:00:00Z");

/** Why a signed copy can't be made of this post, or null when it can. A quiet
 * reason is expected and not reported. */
async function refuseParent(
  post: MediaAsset,
  trustConfig: TrustConfig,
): Promise<{ reason: string; quiet: boolean } | null> {
  let store;
  try {
    store = await readOriginalStore(post, trustConfig);
  } catch (e) {
    return { reason: `unreadable manifest: ${String(e)}`, quiet: false };
  }
  // A JPEG without one is a video's poster.
  if (!store) return { reason: "no manifest", quiet: post.mimeType === "image/jpeg" };
  const active = getActiveManifest(store);
  const failures = (store.validation_status ?? []).map(({ code }) => code);
  if (failures.length > 0) {
    const signedAt = active ? readSignatureTime(active) : null;
    const retiredRoot =
      failures.every((code) => code === "signingCredential.untrusted") &&
      signedAt !== null &&
      signedAt < RETIRED_ROOT_UNTIL;
    return { reason: failures.join(", "), quiet: retiredRoot };
  }
  const { issuer, common_name } = active?.signature_info ?? {};
  const source = issuer ? identifyTrustSource(issuer, common_name, trustConfig) : null;
  if (source !== "realreel" && source !== "realreel-web") {
    return { reason: `not a RealReel upload (${source ?? issuer ?? "no signer"})`, quiet: false };
  }
  return null;
}

export interface Copy {
  bytes: Buffer;
  contentType: "image/jpeg" | "video/mp4";
  signed: boolean;
  /** Its file name, which its manifest also gives. */
  title: string;
}

/** Who a copy is made for. */
export interface Caller {
  /** Aborts when they leave. */
  signal: AbortSignal;
  /** Hears how much of a video is encoded, 0 to 1. */
  onProgress?: (fraction: number) => void;
}

interface Entry {
  copy: Promise<Copy>;
  madeAt: number;
  /** 0 until the copy is finished. */
  bytes: number;
  callers: Set<Caller>;
  encoded: number | null;
  stop: AbortController;
}

/** A token's life. */
const KEEP_MS = 5 * 60_000;
const KEEP_BYTES = 100 * 1024 * 1024;

/**
 * Finished copies, each kept for a token's life. The same request again, or a
 * new token for the same post, gets the same file, with no drawing, signature
 * or timestamp. Requests that arrive together share one copy, which stops when
 * the last of them leaves. A copy that failed is not kept.
 */
export class CopyCache {
  private readonly copies = new Map<string, Entry>();
  private bytes = 0;

  constructor(private readonly now = Date.now) {}

  async get(
    request: CopyRequest,
    label: Label,
    caller: Caller,
    make: (work: Required<Caller>) => Promise<Copy>,
  ): Promise<Copy> {
    this.forgetOld();
    const { mediaId, mediaUrl, username, avatarUrl, url, qrEnabled } = request;
    const key = JSON.stringify([mediaId, mediaUrl, username, avatarUrl ?? "", url, label, qrEnabled === true]);
    const entry = this.copies.get(key) ?? this.start(key, make);
    entry.callers.add(caller);
    if (entry.bytes === 0 && entry.encoded !== null) caller.onProgress?.(entry.encoded);
    const left = new Promise<never>((_, reject) => {
      caller.signal.addEventListener("abort", () => reject(caller.signal.reason as Error), { once: true });
    });
    try {
      return await Promise.race([entry.copy, left]);
    } finally {
      entry.callers.delete(caller);
      if (entry.callers.size === 0 && entry.bytes === 0) {
        if (this.copies.get(key) === entry) this.copies.delete(key);
        entry.stop.abort();
      }
    }
  }

  private start(key: string, make: (work: Required<Caller>) => Promise<Copy>): Entry {
    const stop = new AbortController();
    const onProgress = (fraction: number) => {
      entry.encoded = fraction;
      for (const caller of entry.callers) caller.onProgress?.(fraction);
    };
    const entry: Entry = {
      copy: make({ signal: stop.signal, onProgress }),
      madeAt: this.now(),
      bytes: 0,
      callers: new Set(),
      encoded: null,
      stop,
    };
    this.copies.set(key, entry);
    entry.copy.then(
      ({ bytes }) => {
        if (this.copies.get(key) !== entry) return;
        entry.bytes = bytes.length;
        this.bytes += bytes.length;
        this.forgetOld();
      },
      () => {}, // Each caller gets the failure from `get`.
    );
    return entry;
  }

  /** Finished copies, from the oldest, the Map's first. */
  private forgetOld(): void {
    for (const [key, entry] of this.copies) {
      if (this.now() - entry.madeAt < KEEP_MS && this.bytes <= KEEP_BYTES) return;
      if (entry.bytes === 0) continue;
      this.copies.delete(key);
      this.bytes -= entry.bytes;
    }
  }
}

/** The media bucket's own limit. */
const MAX_VIDEO_BYTES = 75 * 1024 * 1024;

/** A photo takes about a second, a minute of HDR video about one minute. This
 * bounds one whose transcoder hangs, which would otherwise keep everyone
 * asking for it waiting. */
const DRAW_TIMEOUT_MS = { "image/jpeg": 60_000, "video/mp4": 240_000 };

/** The post's photo or video, or a video's poster, with the watermark on it:
 * signed when the post's credentials allow. Throws SignerError for a request
 * that can't be served. */
export async function makeCopy(
  request: CopyRequest,
  label: Label,
  deps: SignerDeps,
  config: Pick<Config, "assetStorageHostAllowlist" | "isProduction" | "maxPhotoBytes" | "outputBuckets">,
  { signal, onProgress }: Required<Caller>,
): Promise<Copy> {
  const postAt = parseStorageUrl(request.mediaUrl, "post", config);
  const avatarAt = request.avatarUrl ? parseStorageUrl(request.avatarUrl, "avatar", config) : null;
  const isVideo = postAt.path.endsWith(".mp4");
  const contentType = isVideo ? "video/mp4" : "image/jpeg";
  const title = `realreel-${request.username.slice(1)}-${Date.now()}.${isVideo ? "mp4" : "jpg"}`;
  const [post, avatar] = await Promise.all([
    downloadOriginal(postAt, isVideo ? MAX_VIDEO_BYTES : config.maxPhotoBytes),
    // Without one the transcoder draws their initial, so the copy is still made.
    avatarAt && downloadOriginal(avatarAt, config.maxPhotoBytes).catch(() => null),
  ]);
  if (sniffContainer(post) !== (isVideo ? "isobmff" : "jpeg")) {
    throw new SignerError("UNSUPPORTED_MEDIA", `the post is not ${contentType}`);
  }

  signal.throwIfAborted();
  const drawing = { post, avatar, username: request.username, label, qrUrl: request.qrEnabled ? request.url : null };
  const drawingSignal = AbortSignal.any([signal, AbortSignal.timeout(DRAW_TIMEOUT_MS[contentType])]);
  const [{ bytes: drawn, thumbnail }, refusal] = await Promise.all([
    isVideo
      ? watermarkVideo(deps, drawing, drawingSignal, onProgress)
      : watermarkPhoto(deps, drawing, drawingSignal).then((bytes) => ({ bytes, thumbnail: undefined })),
    refuseParent({ buffer: post, mimeType: contentType }, deps.trustConfig),
  ]);
  const unsigned: Copy = { bytes: drawn, contentType, signed: false, title };
  if (refusal) {
    if (!refusal.quiet) {
      Sentry.captureMessage("copy_unsigned", {
        level: "warning",
        tags: { stage: "copy_parent" },
        extra: { reason: refusal.reason, post: postAt.path },
      });
    }
    return unsigned;
  }
  signal.throwIfAborted();
  try {
    const removed = await (isVideo ? lostFromVideo(post, drawn) : lostFromPhoto(post, drawn));
    const bytes = await signManifest(
      {
        manifest: buildCopyManifest(contentType, title, deps.version, removed),
        original: { asset: { buffer: post, mimeType: contentType }, title: postAt.path.split("/")[1]! },
        timestampOriginal: false,
        output: { buffer: drawn, mimeType: contentType },
        cover: thumbnail,
        // For a photo. The default 1024 would add about 180 KB.
        thumbnailLongEdge: 256,
        trustConfig: deps.trustConfig,
        key: deps.key,
      },
      deps.timestampAuthorities,
    );
    return { ...unsigned, bytes, signed: true };
  } catch (e) {
    Sentry.captureException(e, { tags: { stage: "copy_sign" }, extra: { post: postAt.path } });
    return unsigned;
  }
}

// The names of the metadata a post carried and its copy doesn't.

const lostFromPhoto = (post: Buffer, copy: Buffer): string[] =>
  diffRemovedMetadata(
    inventoryJpegMetadata(post.toString("latin1"), piexif.TAGS),
    inventoryJpegMetadata(copy.toString("latin1"), piexif.TAGS),
  );

async function lostFromVideo(post: Buffer, copy: Buffer): Promise<string[]> {
  const [before, after] = [await readVideoMetadata(post), await readVideoMetadata(copy)];
  const sameLocation = isDeepStrictEqual(before.coordinates, after.coordinates);
  return [...before.names]
    .filter((name) => !after.names.has(name) || (name === "location" && !sameLocation))
    .sort();
}
