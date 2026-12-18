// Main verify orchestrator. Called by the /verify route handler in
// server.ts AFTER auth + SSRF + If-Match guards have passed.
//
//   1. Hand the asset bytes to c2pa-node's Reader.fromAsset() with
//      trust-sources.yaml's roots as the only anchors.
//   2. Reader returns null if no C2PA provenance is embedded → reject
//      as MANIFEST_MALFORMED.
//   2b. Refuse generative-AI provenance declared on the active manifest or
//      any manifest it references → AI_GENERATED. Ahead of trust on
//      purpose: a trusted camera's AI output and a foreign generator's read
//      the same code.
//   3. Identify the trust source from the active manifest's
//      signature_info.issuer.
//   4. Force-wrap: the active manifest MUST be RealReel-signed, by an
//      enrolled device (realreel) or the web-signer (realreel_web). A
//      foreign-issuer active manifest (a raw single-stage Pixel capture
//      uploaded directly) is rejected — every upload must carry a
//      RealReel Stage 2. Both run verifyRealReel and differ only in how it
//      ties the upload to its signer.
//   5. Run the realreel profile; it returns the sanitized manifest store,
//      which the orchestrator passes back to the caller.

import { Reader } from "@contentauth/c2pa-node";
import { stat } from "node:fs/promises";
import { VerifyError, VerifyErrorCode } from "./errors.js";
import type { PlayIntegrityConfig } from "./config.js";
import type { TrustConfig } from "./trust/types.js";
import { makeTrustSourceResolver } from "./trust/dispatcher.js";
import { sniffContainer } from "./container-sniff.js";
import { enforceNoGenerativeAi } from "./generative-ai.js";
import { verifyRealReel } from "./profiles/realreel.js";
import { postgresAdapter } from "./db.js";
import type { VerifierDatastore } from "./ports.js";
import type { SanitizedManifestStore } from "./sanitize.js";
import {
  type ManifestStoreShape,
  getActiveManifest,
} from "./c2pa-shape.js";
import {
  checkCertValidityTimeBounds,
  readTsaState,
  SYSTEM_CLOCK,
  type Clock,
} from "./cert-validity.js";
import { deriveMetadata, type DerivedMetadata } from "./derive-metadata.js";
import { enforceLocationPrivacy } from "./location-privacy.js";
import {
  ALLOWED_UPLOAD_MIME_TYPES,
  type LocationLevel,
} from "@realreel/c2pa-trust-core";

/** A media file in memory or on disk. */
export type MediaAsset =
  | { buffer: Buffer; mimeType: string }
  | { path: string; mimeType: string };

export interface VerifyArgs {
  assetBytes: Buffer;
  mimeType: string;
  /** The uploader's JWT subject. An upload signed by the web-signer must
   *  carry a challenge issued to this user. A device-signed upload is not
   *  checked against it: Stage-2 attestation forces own-key signing; the
   *  enrollment-time user_id↔key_id link is the revocation handle, not an
   *  upload-time check. */
  expectedUserId: string;
  /** The uploader's declared location choice, forwarded UNSIGNED from the
   *  request (server.ts validates it). Drives the location-privacy gate: a
   *  non-precise level forbids any GPS in the bytes or the signed assertion.
   *  Required — no default — so a caller can't silently skip the check. See
   *  location-privacy.ts. */
  declaredLocation: LocationLevel;
  trustConfig: TrustConfig;
  /** Optional Play Integrity config threaded through to the realreel profile
   *  for Android manifest validation. Lenient when undefined (profile accepts
   *  the structural envelope but skips the JWS decode); set in production via
   *  PLAY_INTEGRITY_PACKAGE_NAME + PLAY_INTEGRITY_CLOUD_PROJECT_NUMBER. */
  playIntegrityConfig?: PlayIntegrityConfig;
  /** When true, the realreel profile requires Stage 2 upload-time attestation
   *  matching the signing-key platform (iOS → app_attest, Android →
   *  play_integrity). When false, the lenient gate applies:
   *  validate-if-present, accept-if-absent. Set from ATTESTATION_REQUIRED. */
  attestationRequired?: boolean;
  /** Optional clock for the time-bound cert-validity gates. Tests inject a
   *  fixed `now`; production defaults to SYSTEM_CLOCK. */
  clock?: Clock;
  /** Datastore adapter for the revocation lookup + attestation nonce burn
   *  (see src/ports.ts). Defaults to the Postgres-backed `postgresAdapter`;
   *  an OSS integrator injects their own VerifierDatastore here. */
  datastore?: VerifierDatastore;
  /** When true, c2pa-rs fetches OCSP status from the responders the trust
   *  sources declare (`revocation.ocsp_hosts`), and a capture from a source
   *  with `on_unreachable: reject` needs a `notRevoked` answer. Set from
   *  NETWORK_REVOCATION; off by default so tests and local runs make no
   *  network request. */
  networkRevocation?: boolean;
}

export interface VerifyResult {
  sanitizedManifest: SanitizedManifestStore;
  /** Displayed metadata derived server-side from the verified upload — the
   *  single trust boundary for the values media.metadata / media.location /
   *  media.metadata_type hold. The edge function inserts exactly this, never a
   *  client-supplied field. See derive-metadata.ts. */
  derived: DerivedMetadata;
  /** Per-profile dedup key derived from the verified capture + signed upload
   *  extent. The edge function writes it to media.content_hash, whose
   *  UNIQUE(user_id, content_hash) index rejects a re-post to the same profile.
   *  See verifyRealReel / @realreel/c2pa-trust-core buildContentIdentity. */
  contentHash: string;
}

// c2pa settings for Reader.fromAsset, as c2pa-rs's own JSON. c2pa-rs ignores a
// key it doesn't know, so a misspelled one is silent. verify_timestamp_trust
// pins the current c2pa-rs default.
//
// core.allowed_network_hosts is the whole of c2pa-rs's outbound allow-list — the
// OCSP responders trust-sources.yaml declares — and is checked on every request
// c2pa-rs makes; an empty list blocks all of them. remote_manifest_fetch stays
// off: a remote-manifest reference is an attacker-chosen URL. ocsp_fetch is on
// only for the second, network-revocation read (readStoreWithOcsp); c2pa-rs
// then queries a responder for every chain it parses, before checking the
// signature, and a chain whose responder is off the list reads
// signingCredential.ocsp.inaccessible (informational, so the profile requires
// the positive answer itself — see enforceParentRevocationStatus).
//
// Never through c2pa-node's settings helpers: up to 0.9.12 they drop timestamp
// anchors, and resolveSettings GETs any anchors handed to it as a URL.
//
// Takes only the anchors and host list so the conformance harness
// (src/harness/) can hand c2pa-rs a Program-supplied trust list through this
// exact function — same settings, different anchors, no network.
// c2pa-rs's built-in list of accepted signing-cert EKUs. Building its trust
// policy from settings clears that list and reloads it only from trust_config,
// so without this a leaf whose EKUs are only C2PA claim signing / document
// signing reads signingCredential.invalid. Lockstep with photo-attest's native
// settings (signing-ekus.test.ts).
export const C2PA_SIGNING_EKU_OIDS = [
  "1.3.6.1.5.5.7.3.4", // id-kp-emailProtection
  "1.3.6.1.5.5.7.3.36", // id-kp-documentSigning
  "1.3.6.1.5.5.7.3.8", // id-kp-timeStamping
  "1.3.6.1.5.5.7.3.9", // id-kp-OCSPSigning
  "1.3.6.1.4.1.311.76.59.1.9", // MS C2PA signing
  "1.3.6.1.4.1.62558.2.1", // C2PA claim signing
];
export const C2PA_SIGNING_EKU_CONFIG = `${C2PA_SIGNING_EKU_OIDS.join("\n")}\n`;

type Anchors = Pick<TrustConfig, "signerAnchorsPem" | "tsaAnchorsPem">;

/** c2pa-rs's `trust` settings. From 0.91.9 it checks a timestamp against `tsa`
 *  anchors alone, so a TSA root loaded as `manifest` leaves every timestamp
 *  untrusted.
 *
 *  Both entries share a name, which c2pa-rs puts in its explanations. Google's
 *  root is in both, and earlier engines try the entries in random order, so two
 *  names would make the same read differ from run to run. */
export function trustSettings({ signerAnchorsPem, tsaAnchorsPem }: Anchors): object {
  const anchors = [
    {
      trust_anchors: signerAnchorsPem,
      trust_uri: "system_anchors",
      trust_kind: "manifest",
      trust_config: C2PA_SIGNING_EKU_CONFIG,
    },
    { trust_anchors: tsaAnchorsPem, trust_uri: "system_anchors", trust_kind: "tsa" },
  ].filter((entry) => entry.trust_anchors);
  return { trust_config: C2PA_SIGNING_EKU_CONFIG, ...(anchors.length > 0 ? { anchors } : {}) };
}

export function buildVerifierSettings(
  trust: Anchors & Pick<TrustConfig, "ocspHosts">,
  networkRevocation = false,
): string {
  return JSON.stringify({
    trust: trustSettings(trust),
    core: { allowed_network_hosts: trust.ocspHosts },
    verify: {
      verify_timestamp_trust: true,
      remote_manifest_fetch: false,
      ocsp_fetch: fetchesOcsp(trust, networkRevocation),
    },
  });
}

/** True when the settings buildVerifierSettings emits make c2pa-rs contact
 *  an OCSP responder. */
export function fetchesOcsp(
  trust: Pick<TrustConfig, "ocspHosts">,
  networkRevocation: boolean,
): boolean {
  return networkRevocation && trust.ocspHosts.length > 0;
}

// c2pa-rs's HTTP client carries no timeout, so a read with OCSP fetch on is
// bounded here: the request is released and the native read runs on to
// completion unobserved. 10 s bounds the whole read (parse plus one or two
// responder round trips, about 1.5 s cold) inside the route's other budgets
// (15 s storage fetch, 10 s ffprobe).
export const OCSP_FETCH_TIMEOUT_MS = 10_000;

// A slow core's SHA-256. It sets a limit, so it errs low.
const HASHED_BYTES_PER_MS = 100_000;

export function withOcspTimeout<T>(
  read: Promise<T>,
  ms = OCSP_FETCH_TIMEOUT_MS,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () =>
        reject(
          new VerifyError(
            VerifyErrorCode.VERIFIER_UNAVAILABLE,
            `c2pa read with OCSP fetch exceeded ${ms} ms`,
            { category: "ocsp" },
          ),
        ),
      ms,
    );
  });
  return Promise.race([read, timeout]).finally(() => clearTimeout(timer));
}

// The network revocation read: the same bytes again, OCSP fetch on. c2pa-rs
// queries a responder for every claim it parses before checking signature or
// trust, so an uploader-controlled store reaches the network only through
// this call, which the profile makes for a wrap whose capture source declares
// responders and only after every structural gate has passed — a handful of
// claims at most. Costs one extra parse. The store it returns differs from
// the offline one only in the OCSP codes the profile then judges.
//
// A file on disk can be gigabytes, and the timeout covers hashing it again.
//
// The host allow-list is the capture source's own responders, not every
// source's: c2pa-rs asks whichever responder the cert itself names, and the
// fetched answer doesn't say which one replied, so a wider list would let
// one source's responder vouch for a cert claiming to be another source.
export async function readStoreWithOcsp(
  asset: MediaAsset,
  trustConfig: TrustConfig,
  ocspHosts: readonly string[],
): Promise<ManifestStoreShape> {
  const hashingMs = "path" in asset ? (await stat(asset.path)).size / HASHED_BYTES_PER_MS : 0;
  const reader = await withOcspTimeout(
    Reader.fromAsset(
      asset,
      buildVerifierSettings({ ...trustConfig, ocspHosts }, true),
    ),
    OCSP_FETCH_TIMEOUT_MS + hashingMs,
  );
  if (reader === null) {
    throw new VerifyError(
      VerifyErrorCode.MANIFEST_MALFORMED,
      "asset has no embedded C2PA provenance",
    );
  }
  return reader.json() as unknown as ManifestStoreShape;
}

export async function verify(args: VerifyArgs): Promise<VerifyResult> {
  const {
    assetBytes,
    mimeType,
    expectedUserId,
    declaredLocation,
    trustConfig,
    playIntegrityConfig,
    attestationRequired = false,
    clock = SYSTEM_CLOCK,
    datastore = postgresAdapter,
    networkRevocation = false,
  } = args;

  // Gate the client-supplied mimeType BEFORE it selects a c2pa-rs asset
  // handler. The edge function runs the same allowlist for a cheap 400;
  // this is the trust-boundary copy. JPEG-vs-ISOBMFF is the only handler
  // boundary to police: c2pa-rs serves every allowed ISOBMFF type
  // (mp4/mov/heic/heif) with the single BmffIO handler.
  const normalizedMime = mimeType.toLowerCase();
  if (!ALLOWED_UPLOAD_MIME_TYPES.has(normalizedMime)) {
    throw new VerifyError(
      VerifyErrorCode.MANIFEST_MALFORMED,
      `unsupported mimeType '${mimeType}'`,
    );
  }
  const expectedContainer =
    normalizedMime === "image/jpeg" ? "jpeg" : "isobmff";
  if (sniffContainer(assetBytes) !== expectedContainer) {
    throw new VerifyError(
      VerifyErrorCode.MANIFEST_MALFORMED,
      `asset bytes do not match declared mimeType '${mimeType}'`,
    );
  }

  // Offline read: no network, whatever the store holds. The network
  // revocation read, when enabled, happens inside the profile once the store
  // has passed every structural gate (see readStoreWithOcsp).
  let reader: Reader | null;
  try {
    reader = await Reader.fromAsset(
      { buffer: assetBytes, mimeType: normalizedMime },
      buildVerifierSettings(trustConfig),
    );
  } catch (e) {
    // Reader throws on parse-level errors (truncated JUMBF, etc.).
    throw new VerifyError(
      VerifyErrorCode.MANIFEST_MALFORMED,
      e instanceof Error ? e.message : String(e),
    );
  }

  if (reader === null) {
    // No C2PA provenance embedded in the asset.
    throw new VerifyError(
      VerifyErrorCode.MANIFEST_MALFORMED,
      "asset has no embedded C2PA provenance",
    );
  }

  // Serialize the manifest store to its plain-object form. The runtime
  // shape comes from @contentauth/c2pa-types' ManifestStore; we use
  // the narrow ManifestStoreShape from c2pa-shape.ts which captures
  // exactly what the verifier reads.
  const store = reader.json() as unknown as ManifestStoreShape;

  // Generative-AI provenance is disqualifying on its own, whoever signed it:
  // the active manifest or any manifest it references declaring that a model
  // produced or changed the content is refused before issuer resolution, so
  // a trusted camera's AI output and a foreign generator's both read
  // AI_GENERATED rather than a trust or structure code. The client preflight
  // gate runs the same policy at the same position.
  enforceNoGenerativeAi(store);

  const issuer = readActiveIssuer(store);
  if (!issuer) {
    throw new VerifyError(
      VerifyErrorCode.MANIFEST_MALFORMED,
      "active manifest signature_info.issuer is missing",
    );
  }
  const commonName = readActiveCommonName(store);

  // One resolver for both manifests: the active lookup here, the parent
  // lookup inside verifyRealReel — so the two can't drift on matching rules.
  const resolveSource = makeTrustSourceResolver(trustConfig);
  const source = resolveSource(issuer, commonName);
  if (!source) {
    // c2pa-node validated the chain to one of our trust anchors, but the
    // issuer identity doesn't resolve to a configured source. Shouldn't
    // happen if the shared trust list, the verifier YAML, and the on-disk
    // PEMs are in sync — a "verifier misconfiguration" signal.
    throw new VerifyError(
      VerifyErrorCode.UNTRUSTED_ISSUER,
      `issuer '${issuer}' does not match any configured trust source`,
    );
  }

  // Force-wrap: the ACTIVE manifest must be RealReel-signed. We dispatch on
  // verification_profile (not source.id) so a future transitional second
  // RealReel root for CA rotation — same profile, different id — still
  // ingests. A foreign-issuer active manifest (a raw single-stage Pixel
  // capture uploaded directly) is rejected here: the Pixel root stays in the
  // trust bundle ONLY to validate Pixel *parents* in wrap mode, never to
  // ingest a Pixel-active file. UNTRUSTED_ISSUER is the closest existing
  // code — the cert chain is trusted, but not as a RealReel Stage 2.
  const isWebUpload = source.profile === "realreel_web";
  if (source.profile !== "realreel" && !isWebUpload) {
    throw new VerifyError(
      VerifyErrorCode.UNTRUSTED_ISSUER,
      `active manifest issuer '${issuer}' (${source.name}) is not RealReel — ` +
        `every upload must carry a RealReel Stage 2 manifest (force-wrap); ` +
        `raw single-stage ${source.name} files are not accepted`,
    );
  }

  // Time-bound cert-validity gates 1+2: Trusted-TSA-when-present and
  // future-dated signature. Reads validation_results.activeManifest BEFORE
  // sanitize drops it. Active manifest is guaranteed present here —
  // readActiveIssuer above would have thrown otherwise. Gate 3 (the
  // ledger-backed validity window) runs inside verifyRealReel once the
  // Stage-2 ledger row is fetched, so tsaState is threaded through.
  const active = getActiveManifest(store)!;
  const tsaState = readTsaState(store);
  checkCertValidityTimeBounds({ active, tsaState, clock });

  const { sanitized, contentHash } = await verifyRealReel(
    store,
    source.id,
    resolveSource,
    playIntegrityConfig,
    attestationRequired,
    datastore,
    tsaState,
    fetchesOcsp(trustConfig, networkRevocation)
      ? (ocspHosts) =>
          readStoreWithOcsp({ buffer: assetBytes, mimeType: normalizedMime }, trustConfig, ocspHosts)
      : undefined,
    isWebUpload ? expectedUserId : undefined,
  );

  // Derive displayed metadata from the now-verified bytes + active manifest.
  // Runs only after every gate above passed, so the bytes are hash-bound and
  // the probe is sound. `active` is the Stage-2 RealReel manifest, which
  // carries c2pa.metadata (legacy stds.exif/stds.iptc for pre-cutover app
  // builds) even for a wrapped Pixel parent.
  const derived = await deriveMetadata({ assetBytes, mimeType: normalizedMime, active });

  // Location-privacy backstop (see location-privacy.ts): reject a declared-level
  // violation (non-precise upload carrying GPS) or a file-byte GPS leak.
  enforceLocationPrivacy(derived, declaredLocation);

  return { sanitizedManifest: sanitized, derived, contentHash };
}

// Resolve the active manifest's signature_info.issuer via the shared
// helper. See c2pa-shape.ts for the active_manifest-is-a-label rule.
function readActiveIssuer(store: ManifestStoreShape): string | null {
  return getActiveManifest(store)?.signature_info?.issuer ?? null;
}

// Resolve the active manifest's signature_info.common_name. Pinned by
// the entries in TRUSTED_ISSUERS whose commonNameMatch is set.
// May legitimately be absent on a manifest — identifyTrustSource treats
// null and undefined identically for the equality check.
function readActiveCommonName(store: ManifestStoreShape): string | null {
  return getActiveManifest(store)?.signature_info?.common_name ?? null;
}
