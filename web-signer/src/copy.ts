// Shared copies of posts, which the public watermark service asks for. The
// transcoder draws the watermark; this signs the copy as an edit of the posted
// file. A post whose credentials can't be built on gets its copy unsigned.

import { createHmac, timingSafeEqual } from "node:crypto";
import { getActiveManifest } from "@realreel/c2pa-trust-core";
import { diffRemovedMetadata, inventoryJpegMetadata } from "@realreel/c2pa-trust-core/upload";
import {
  identifyTrustSource,
  readOriginalStore,
  readSignatureTime,
  sniffContainer,
  type TrustConfig,
} from "@realreel/verifier/original";
import * as Sentry from "@sentry/node";
import piexif from "piexifjs";
import type { Config } from "./config.js";
import { SignerError } from "./errors.js";
import { buildCopyManifest } from "./manifest.js";
import { COPY_TIMESTAMP_AUTHORITIES, signManifest } from "./sign-manifest.js";
import type { SignerDeps } from "./signer.js";
import { downloadOriginal, parseStorageUrl } from "./storage.js";
import { watermarkPhoto } from "./transcoder.js";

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
 * `.labeled-photo` or `.labeled-video` for a labeled post.
 */
export function checkToken(request: CopyRequest, key: string, now = Date.now()): { label: Label } {
  const refused = () => new SignerError("UNAUTHORIZED", "invalid or expired token", 401);
  const [signature = "", expiresAt = "", suffix, ...rest] = request.token.split(".");
  const label = suffix === undefined ? null : LABELS.get(suffix);
  if (rest.length > 0 || label === undefined || !/^\d+$/.test(expiresAt) || now > Number(expiresAt)) {
    throw refused();
  }
  const { mediaId, mediaUrl, username, avatarUrl, url } = request;
  const sealed = [mediaId, mediaUrl, username, avatarUrl ?? "", url, expiresAt, ...(suffix ? [suffix] : [])];
  const expected = createHmac("sha256", key).update(sealed.join("|")).digest();
  const given = Buffer.from(signature, "hex");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) throw refused();
  return { label };
}

/** Before this, devices signed under a root that is no longer trusted. */
const RETIRED_ROOT_UNTIL = new Date("2026-09-21T00:00:00Z");

/** Why a signed copy can't be made of this post, or null when it can. A quiet
 * reason is expected and not reported. */
async function refuseParent(
  post: Buffer,
  trustConfig: TrustConfig,
): Promise<{ reason: string; quiet: boolean } | null> {
  let store;
  try {
    store = await readOriginalStore({ buffer: post, mimeType: "image/jpeg" }, trustConfig);
  } catch (e) {
    return { reason: `unreadable manifest: ${String(e)}`, quiet: false };
  }
  // A video's poster.
  if (!store) return { reason: "no manifest", quiet: true };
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
  jpeg: Buffer;
  signed: boolean;
  /** Its file name, which its manifest also gives. */
  title: string;
}

/** A token's life. */
const KEEP_MS = 5 * 60_000;
const KEEP_BYTES = 100 * 1024 * 1024;

/**
 * Finished copies, each kept for a token's life. The same request again, or a
 * new token for the same post, gets the same file, with no drawing, signature
 * or timestamp. Requests that arrive together share one copy. A copy that
 * failed is not kept.
 */
export class CopyCache {
  private readonly copies = new Map<string, { copy: Promise<Copy>; madeAt: number; bytes: number }>();
  private bytes = 0;

  constructor(private readonly now = Date.now) {}

  get(request: CopyRequest, label: Label, make: () => Promise<Copy>): Promise<Copy> {
    this.forgetOld();
    const { mediaId, mediaUrl, username, avatarUrl, url, qrEnabled } = request;
    const key = JSON.stringify([mediaId, mediaUrl, username, avatarUrl ?? "", url, label, qrEnabled === true]);
    const kept = this.copies.get(key);
    if (kept) return kept.copy;
    const entry = { copy: make(), madeAt: this.now(), bytes: 0 };
    this.copies.set(key, entry);
    entry.copy.then(
      ({ jpeg }) => {
        if (this.copies.get(key) !== entry) return;
        entry.bytes = jpeg.length;
        this.bytes += jpeg.length;
        this.forgetOld();
      },
      () => {
        if (this.copies.get(key) === entry) this.copies.delete(key);
      },
    );
    return entry.copy;
  }

  /** From the oldest, the Map's first. */
  private forgetOld(): void {
    for (const [key, entry] of this.copies) {
      if (this.now() - entry.madeAt < KEEP_MS && this.bytes <= KEEP_BYTES) return;
      this.copies.delete(key);
      this.bytes -= entry.bytes;
    }
  }
}

/** A copy takes about a second. This bounds one whose transcoder hangs, which
 * would otherwise keep everyone asking for it waiting. */
const DRAW_TIMEOUT_MS = 60_000;

/** The post's photo, or a video's poster, with the watermark on it: signed
 * when the post's credentials allow. Throws SignerError for a request that
 * can't be served. */
export async function makeCopy(
  request: CopyRequest,
  label: Label,
  title: string,
  deps: SignerDeps,
  config: Pick<Config, "assetStorageHostAllowlist" | "isProduction" | "maxPhotoBytes">,
): Promise<Copy> {
  const postAt = parseStorageUrl(request.mediaUrl, "post", config);
  const avatarAt = request.avatarUrl ? parseStorageUrl(request.avatarUrl, "avatar", config) : null;
  const [post, avatar] = await Promise.all([
    downloadOriginal(postAt, config.maxPhotoBytes),
    avatarAt && downloadOriginal(avatarAt, config.maxPhotoBytes),
  ]);
  if (sniffContainer(post) !== "jpeg") throw new SignerError("UNSUPPORTED_MEDIA", "the post is not a JPEG");

  const [drawn, refusal] = await Promise.all([
    watermarkPhoto(
      deps,
      post,
      avatar,
      { username: request.username, label, qrUrl: request.qrEnabled ? request.url : null },
      AbortSignal.timeout(DRAW_TIMEOUT_MS),
    ),
    refuseParent(post, deps.trustConfig),
  ]);
  if (refusal) {
    if (!refusal.quiet) {
      Sentry.captureMessage("copy_unsigned", {
        level: "warning",
        tags: { stage: "copy_parent" },
        extra: { reason: refusal.reason, post: postAt.path },
      });
    }
    return { jpeg: drawn, signed: false, title };
  }
  try {
    const removed = diffRemovedMetadata(
      inventoryJpegMetadata(post.toString("latin1"), piexif.TAGS),
      inventoryJpegMetadata(drawn.toString("latin1"), piexif.TAGS),
    );
    const jpeg = await signManifest(
      {
        manifest: buildCopyManifest(title, deps.version, removed),
        original: { asset: { buffer: post, mimeType: "image/jpeg" }, title: postAt.path.split("/")[1]! },
        output: { buffer: drawn, mimeType: "image/jpeg" },
        // The default 1024 would add about 180 KB.
        thumbnailLongEdge: 256,
        trustAnchorsPem: deps.trustConfig.trustAnchorsBundle,
        key: deps.key,
      },
      deps.timestampAuthorities ?? COPY_TIMESTAMP_AUTHORITIES,
    );
    return { jpeg, signed: true, title };
  } catch (e) {
    Sentry.captureException(e, { tags: { stage: "copy_sign" }, extra: { post: postAt.path } });
    return { jpeg: drawn, signed: false, title };
  }
}
