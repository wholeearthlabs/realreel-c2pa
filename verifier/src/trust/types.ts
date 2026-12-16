// Types for the trust-source layer.
//
// TrustSource: one entry in trust-sources.yaml after loading + reading the
// referenced PEM. The yaml-derived fields stay snake_case to match the
// public-facing format; runtime-derived fields (rootCertPem) are camelCase.
//
// The `issuerMatch` string used by identifyTrustSource() is NOT carried
// here — it lives on `@realreel/c2pa-trust-core` TRUSTED_ISSUERS, joined
// by `id`. This way the React Native client preflight gate and the server
// dispatcher read from the same authoritative list.

// Verification profile = role this trust anchor plays at ingestion.
//   "realreel"          — eligible to sign a capture and the ACTIVE (Stage 2)
//                         manifest, with a key enrolled on a device.
//   "realreel_web"      — eligible to sign the ACTIVE manifest of an upload
//                         made on the website, and nothing else: refused as a
//                         capture and as a timestamp Update Manifest.
//   "wrap_parent_only"  — trusted ONLY as a Stage 1 parent inside a
//                         RealReel-wrapped upload (today: Pixel and ProofMode). Its
//                         root sits in the c2pa-node trust bundle so
//                         parent-chain validation succeeds, but a raw
//                         single-stage upload chained to this root is
//                         rejected at the force-wrap gate.
export type VerificationProfile = "realreel" | "realreel_web" | "wrap_parent_only";

/** Network revocation for the certificates a source signs with. A source
 * that declares it gets a capture accepted only on the responder's
 * `notRevoked` answer; no answer (unreachable, blocked, timed out, stapled
 * away) is a retryable rejection. Sources whose certificates are revoked
 * through the issued-certificates ledger (the RealReel hierarchies) declare
 * none. */
export interface RevocationConfig {
  /** c2pa-rs `HostPattern` strings — `scheme://[*.]host[:port]`, scheme
   * required — naming the source's OCSP responders. The OCSP re-read of a
   * capture from this source may contact only these. */
  ocsp_hosts: string[];
}

export interface TrustSourceConfig {
  id: string;
  name: string;
  description: string;
  root_cert: string;
  verification_profile: VerificationProfile;
  /** Absent: no network revocation check for this source. */
  revocation?: RevocationConfig;
}

export interface TrustSource extends TrustSourceConfig {
  /** PEM contents read from `root_cert` at startup. */
  rootCertPem: string;
}

/**
 * TSA (Time-Stamp Authority) root entry from trust-sources.yaml's top-level
 * `tsa_roots:` array. A TSA root is NOT a content issuer — it only validates
 * RFC 3161 timestamp tokens (sigTst2) embedded in COSE signatures, so it has
 * no verification_profile and no TRUSTED_ISSUERS
 * lockstep. Its PEM is concatenated into the SAME `trustAnchorsBundle`
 * c2pa-node consumes (c2pa-rs uses one trust pool for both signing-cert and
 * TSA validation).
 *
 * The bundled list is typically the full C2PA TSA Trust List
 * (https://github.com/c2pa-org/conformance-public/blob/main/trust-list/C2PA-TSA-TRUST-LIST.pem)
 * — wider than what we emit (DigiCert + SSL.com), but harmless since we still
 * only sign through our two providers, and it future-proofs against C2PA
 * adding more vetted TSAs.
 */
export interface TsaRootConfig {
  id: string;
  /** Operator-facing label only — never consumed by runtime code or emitted
   * on the wire; not validated by the loader. */
  name: string;
  /** Operator-facing description (rotation cadence, why it's bundled, what
   * upstream change triggers a re-vendor). Not validated. */
  description: string;
  /** Path (relative to trust-sources.yaml) to a PEM file containing one
   * or more concatenated TSA root certificates. */
  root_cert: string;
}

export interface TsaRoot extends TsaRootConfig {
  rootCertPem: string;
}

export interface TrustConfig {
  /** All sources from trust-sources.yaml whose root_cert file exists. */
  sources: TrustSource[];

  /** TSA roots from trust-sources.yaml's `tsa_roots:` (post-load). */
  tsaRoots: TsaRoot[];

  /** Concatenated PEM bundle for c2pa-node's settings.trust.trust_anchors:
   *  signer roots AND TSA roots. Pooling is forced — c2pa-rs uses one pool
   *  for both and offers no separate TSA anchor setting (checked against
   *  c2pa-node 0.8.0 / c2pa-rs 0.90.1).
   *
   *  ⚠️ RESIDUAL + MITIGATION: chain validation alone would accept a
   *  manifest chaining to a pooled TSA root (DigiCert, SSL.com) as readily
   *  as one chaining to a camera root. The POLICY layer scopes each
   *  anchor's role — active manifest must resolve to a `realreel` or
   *  `realreel_web` source (force-wrap) and the capture to a capture-capable source
   *  (enforceParentTrustSource); both keyed on an EXACT match of the leaf's
   *  organization (TRUSTED_ISSUERS), which a cert from another pooled CA
   *  meets only if that CA vetted an organization with exactly that legal
   *  name. With NETWORK_REVOCATION=true, a third-party capture must also
   *  get a fetched notRevoked from its own source's OCSP responder. If
   *  c2pa-rs grows a distinct TSA anchor setting, split this bundle. */
  trustAnchorsBundle: string;

  /** Set of source ids whose PEM loaded successfully. Read by
   * identifyTrustSource() on every /verify request — pre-computed so it isn't
   * rebuilt on the hot path. Immutable after the loader returns. */
  loadedIds: ReadonlySet<string>;

  /** Every loaded source's `revocation.ocsp_hosts`, deduplicated: the offline
   * read's allow-list, and non-empty is what enables the OCSP re-read
   * (fetchesOcsp), which narrows to the capture source's own hosts. Empty
   * blocks every c2pa-rs network request. */
  ocspHosts: readonly string[];
}
