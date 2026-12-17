// Environment-driven configuration, read once at startup. Anything required
// and missing throws, so a misconfigured instance never serves.

import { fileURLToPath } from "node:url";

export interface Config {
  port: number;
  isProduction: boolean;
  /** Bearer secret shared with the calling edge function. */
  sharedSecret: string;
  /** Hosts a storage URL may name (`URL.host`, port included). */
  assetStorageHostAllowlist: ReadonlySet<string>;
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
  /** PEM files: the claim-signing chain, leaf first and without the root, and
   * the leaf's P-256 key. */
  signingCertChainPath: string;
  signingKeyPath: string;
  /** Google Geocoding API key. Unset, uploads carry no place label. */
  geocodingApiKey: string | undefined;
  sentryDsn: string | undefined;
}

const MIB = 1024 * 1024;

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

  const hosts = require("ASSET_STORAGE_HOST_ALLOWLIST")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (hosts.length === 0) throw new Error("ASSET_STORAGE_HOST_ALLOWLIST names no host");

  const revocation = env.NETWORK_REVOCATION;
  if (revocation !== "true" && revocation !== "false" && (isProduction || revocation !== undefined)) {
    throw new Error('NETWORK_REVOCATION must be "true" or "false"');
  }

  return {
    port: Number(env.PORT ?? 8080),
    isProduction,
    sharedSecret: require("WEB_SIGNER_SHARED_SECRET"),
    assetStorageHostAllowlist: new Set(hosts),
    maxPhotoBytes: whole("MAX_ORIGINAL_MIB", 50, 512) * MIB,
    // The C2PA engine refuses a file over 10 GB.
    maxVideoBytes: whole("MAX_VIDEO_MIB", 5 * 1024, 9 * 1024) * MIB,
    // Five minutes is about 200 MB, and a signed clip is held in memory.
    maxClipSeconds: whole("MAX_CLIP_SECONDS", 60, 300),
    transcoderUrl: require("TRANSCODER_URL"),
    trustSourcesPath:
      env.TRUST_SOURCES_PATH ??
      fileURLToPath(new URL("../../verifier/trust-sources.yaml", import.meta.url)),
    networkRevocation: revocation === "true",
    signingCertChainPath: require("SIGNING_CERT_CHAIN_PATH"),
    signingKeyPath: require("SIGNING_KEY_PATH"),
    geocodingApiKey: env.GEOCODING_API_KEY || undefined,
    sentryDsn: env.SENTRY_DSN || undefined,
  };
}
