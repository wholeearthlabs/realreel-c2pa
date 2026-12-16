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
  /** Largest original the service downloads. */
  maxOriginalBytes: number;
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

const DEFAULT_MAX_ORIGINAL_MIB = 50;
const MAX_ORIGINAL_MIB_CEILING = 512;

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const require = (name: string): string => {
    const value = env[name]?.trim();
    if (!value) throw new Error(`Missing required env var: ${name}`);
    return value;
  };
  const isProduction = env.NODE_ENV === "production";

  const hosts = require("ASSET_STORAGE_HOST_ALLOWLIST")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (hosts.length === 0) throw new Error("ASSET_STORAGE_HOST_ALLOWLIST names no host");

  const maxMib = Number(env.MAX_ORIGINAL_MIB ?? DEFAULT_MAX_ORIGINAL_MIB);
  if (!Number.isInteger(maxMib) || maxMib < 1 || maxMib > MAX_ORIGINAL_MIB_CEILING) {
    throw new Error(`MAX_ORIGINAL_MIB must be a whole number from 1 to ${MAX_ORIGINAL_MIB_CEILING}`);
  }

  const revocation = env.NETWORK_REVOCATION;
  if (revocation !== "true" && revocation !== "false" && (isProduction || revocation !== undefined)) {
    throw new Error('NETWORK_REVOCATION must be "true" or "false"');
  }

  return {
    port: Number(env.PORT ?? 8080),
    isProduction,
    sharedSecret: require("WEB_SIGNER_SHARED_SECRET"),
    assetStorageHostAllowlist: new Set(hosts),
    maxOriginalBytes: maxMib * 1024 * 1024,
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
