// Environment-driven configuration, read once at startup. Anything required
// and missing throws, so a misconfigured instance never serves.

import { fileURLToPath } from "node:url";

/** Where video jobs go. */
export interface VideoQueue {
  /** projects/<project>/locations/<location>/queues/<queue> */
  queue: string;
  /** Base URL of the video signer. */
  signerUrl: string;
  /** The service account Cloud Tasks calls it as. */
  caller: string;
}

export interface Config {
  port: number;
  isProduction: boolean;
  /** "main" signs photos and queues video jobs. "video" does those jobs, for the
   * queue alone (see the README). "both", for local use, sends them to itself. */
  role: "main" | "video" | "both";
  /** Bearer secret shared with the calling edge function. Unset on "video". */
  sharedSecret: string | undefined;
  /** For shared copies, which the public watermark service asks for: its own
   * bearer secret, and the key get-watermark-token seals each request with.
   * Unset on "video". */
  watermark: { secret: string; tokenKey: string } | undefined;
  /** Set on "main" alone. */
  videoQueue: VideoQueue | undefined;
  /** Hosts a storage URL may name (`URL.host`, port included). */
  assetStorageHostAllowlist: ReadonlySet<string>;
  /** The storage buckets a signed upload may be written to. */
  outputBuckets: ReadonlySet<string>;
  /** Largest photo and video originals the service downloads. */
  maxPhotoBytes: number;
  maxVideoBytes: number;
  /** Longest clip a video post may have, in seconds. */
  maxClipSeconds: number;
  /** Base URL of the transcoder (transcoder/). */
  transcoderUrl: string;
  /** The verifier's trust-sources.yaml. */
  trustSourcesPath: string;
  /** Ask the camera vendor's OCSP responder about a capture before signing,
   * as the verifier does. Must be set explicitly in production. */
  networkRevocation: boolean;
  /** The claim-signing key: a Cloud KMS key version, or for local runs a PEM file. */
  signingKey: { kmsKey: string } | { path: string };
  /** Its certificate: from the CA issuer, which renews it, or for local runs a
   * PEM file of the chain, leaf first and without the root. */
  signingCertificate: { caUrl: string } | { path: string };
  /** Google Geocoding API key. Unset, uploads carry no place label. */
  geocodingApiKey: string | undefined;
  sentryDsn: string | undefined;
}

const MIB = 1024 * 1024;
const KMS_KEY_VERSION =
  /^projects\/[^/]+\/locations\/[^/]+\/keyRings\/[^/]+\/cryptoKeys\/[^/]+\/cryptoKeyVersions\/\d+$/;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const require = (name: string): string => {
    const value = env[name]?.trim();
    if (!value) throw new Error(`Missing required env var: ${name}`);
    return value;
  };
  /** The ceiling is what the code can take, not a recommendation. */
  const whole = (name: string, fallback: number, ceiling: number): number => {
    const value = Number(env[name] || fallback);
    if (!Number.isInteger(value) || value < 1 || value > ceiling) {
      throw new Error(`${name} must be a whole number from 1 to ${ceiling}`);
    }
    return value;
  };
  const isProduction = env.NODE_ENV === "production";

  const role = env.SIGNER_ROLE || (isProduction ? undefined : "both");
  if (role !== "main" && role !== "video" && (role !== "both" || isProduction)) {
    throw new Error('SIGNER_ROLE must be "main" or "video"');
  }

  const hosts = require("ASSET_STORAGE_HOST_ALLOWLIST")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (hosts.length === 0) throw new Error("ASSET_STORAGE_HOST_ALLOWLIST names no host");

  const outputBuckets = (env.OUTPUT_BUCKETS || "media").split(",").map((b) => b.trim());
  if (!outputBuckets.every((b) => /^[a-z0-9_-]+$/.test(b))) {
    throw new Error("OUTPUT_BUCKETS must be bucket names, separated by commas");
  }

  /** Exactly one of two settings. */
  const either = (a: string, b: string): [string | undefined, string | undefined] => {
    const values: [string | undefined, string | undefined] = [env[a]?.trim(), env[b]?.trim()];
    if (!values[0] === !values[1]) throw new Error(`Set either ${a} or ${b}`);
    return values;
  };
  const [kmsKey, keyPath] = either("SIGNING_KMS_KEY", "SIGNING_KEY_PATH");
  if (kmsKey && !KMS_KEY_VERSION.test(kmsKey)) {
    throw new Error("SIGNING_KMS_KEY must name a key version: projects/…/cryptoKeyVersions/<n>");
  }
  const [caUrl, chainPath] = either("SIGNING_CA_URL", "SIGNING_CERT_CHAIN_PATH");
  /** For a service that gets our Google ID token. */
  const tokenUrl = (name: string, url: string): string => {
    if (isProduction && new URL(url).protocol !== "https:") {
      throw new Error(`${name} must be an https URL in production`);
    }
    return url.replace(/\/+$/, "");
  };

  const revocation = env.NETWORK_REVOCATION;
  if (revocation !== "true" && revocation !== "false" && (isProduction || revocation !== undefined)) {
    throw new Error('NETWORK_REVOCATION must be "true" or "false"');
  }

  return {
    port: Number(env.PORT ?? 8080),
    isProduction,
    role,
    sharedSecret: role === "video" ? undefined : require("WEB_SIGNER_SHARED_SECRET"),
    watermark:
      role === "video"
        ? undefined
        : { secret: require("WATERMARK_SIGNER_SECRET"), tokenKey: require("WATERMARK_HMAC") },
    videoQueue:
      role === "main"
        ? {
            queue: require("VIDEO_QUEUE"),
            signerUrl: require("VIDEO_SIGNER_URL").replace(/\/+$/, ""),
            caller: require("VIDEO_QUEUE_CALLER"),
          }
        : undefined,
    assetStorageHostAllowlist: new Set(hosts),
    outputBuckets: new Set(outputBuckets),
    maxPhotoBytes: whole("MAX_ORIGINAL_MIB", 50, 512) * MIB,
    // The C2PA engine refuses a file over 10 GB.
    maxVideoBytes: whole("MAX_VIDEO_MIB", 5 * 1024, 9 * 1024) * MIB,
    // Five minutes is about 200 MB, and a signed clip is held in memory.
    maxClipSeconds: whole("MAX_CLIP_SECONDS", 60, 300),
    transcoderUrl: tokenUrl("TRANSCODER_URL", require("TRANSCODER_URL")),
    trustSourcesPath:
      env.TRUST_SOURCES_PATH ??
      fileURLToPath(new URL("../../verifier/trust-sources.yaml", import.meta.url)),
    networkRevocation: revocation === "true",
    signingKey: kmsKey ? { kmsKey } : { path: keyPath! },
    signingCertificate: caUrl ? { caUrl: tokenUrl("SIGNING_CA_URL", caUrl) } : { path: chainPath! },
    geocodingApiKey: env.GEOCODING_API_KEY || undefined,
    sentryDsn: env.SENTRY_DSN || undefined,
  };
}
