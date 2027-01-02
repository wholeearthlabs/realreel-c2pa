# @realreel/verifier

## 0.17.0

### Minor Changes

- [#175](https://github.com/wholeearthlabs/realreel-c2pa/pull/175) [`23c1123`](https://github.com/wholeearthlabs/realreel-c2pa/commit/23c11239c6a8639aefd2c570c13cea33d53b9677) Thanks [@boojamya](https://github.com/boojamya)! - `/verify` returns a video's `cover`: the JPEG its signed manifest carries as the claim thumbnail, as base64, or null. The video probe reads only the one local file, as MP4, and the download keeps a time limit until its last byte. A video that can't be read to check it for a location is refused as retryable (`VERIFIER_UNAVAILABLE`), unless its manifest shares the coordinates.

## 0.16.0

### Minor Changes

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`9eb4a4b`](https://github.com/wholeearthlabs/realreel-c2pa/commit/9eb4a4b265e5399879cdc8310f23709d5a721f4c) Thanks [@boojamya](https://github.com/boojamya)! - `@contentauth/c2pa-node` 0.12.4 (c2pa-rs 0.92.4). Files get the same verdicts as on 0.9.10. The engine now checks a signer against the camera and RealReel roots alone, so a timestamp authority's root no longer vouches for one, and accepts an OCSP answer only from the CA that issued the certificate or a responder that CA issued. Binary values in the stored manifest JSON are written as `b64'…'`. `buildVerifierSettings` returns c2pa-node settings, to pass to a `Context`, instead of a JSON string. `withOcspTimeout` and the exported EKU list are gone: the engine limits each request to 10 seconds and accepts the same EKUs by default. The conformance harness needs c2patool 0.29.

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`72478ed`](https://github.com/wholeearthlabs/realreel-c2pa/commit/72478edee03e1588752198ca9734c5733052f629) Thanks [@boojamya](https://github.com/boojamya)! - Requires version 2 claims, which every accepted camera and signer writes.

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`746e391`](https://github.com/wholeearthlabs/realreel-c2pa/commit/746e391b5d0c0be1776adf7522d3841d6be528f3) Thanks [@boojamya](https://github.com/boojamya)! - New `./original` entry point: the checks `/verify` runs on an upload's capture, run on the capture file itself, so another service can refuse a capture before it is uploaded. The revoked-key lookup stays in `/verify`, which behaves as before.

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`beeec60`](https://github.com/wholeearthlabs/realreel-c2pa/commit/beeec60ff40ac9086a665e89f691dac16413efcb) Thanks [@boojamya](https://github.com/boojamya)! - Accepts uploads signed by the web-signer, under a new `realreel_web` verification profile: every check of a device upload, with a single-use challenge issued to the posting user in place of the device attestation. `VerifierDatastore` gains `burnWebUpload`, which the Postgres adapter maps to `burn_web_upload_challenge(text, uuid)`.

### Patch Changes

- [#155](https://github.com/wholeearthlabs/realreel-c2pa/pull/155) [`4bdbc6e`](https://github.com/wholeearthlabs/realreel-c2pa/commit/4bdbc6e8cc803a78d3a788dd226e7ff1e6734bdb) Thanks [@boojamya](https://github.com/boojamya)! - Runs on Node 26, the current LTS, which is now the minimum version.

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`72625ad`](https://github.com/wholeearthlabs/realreel-c2pa/commit/72625ada0562e1442984a0c0943ca7ec9436af9f) Thanks [@boojamya](https://github.com/boojamya)! - `findRecordedBindingViolation` also reads the hash check recorded on an upload's entry for a timestamp Update Manifest, and refuses a failure there (`PARENT_BINDING_FAILED`).

- [#157](https://github.com/wholeearthlabs/realreel-c2pa/pull/157) [`6b617c7`](https://github.com/wholeearthlabs/realreel-c2pa/commit/6b617c7602ddbe4e1210c16eb778c6097cec55ec) Thanks [@boojamya](https://github.com/boojamya)! - Runtime dependency updates: `fastify` 5.12.10, a security release, with `fast-uri` 3.1.9 and 4.2.4, and the verifier's `google-auth-library` 11.4.1.

- [#156](https://github.com/wholeearthlabs/realreel-c2pa/pull/156) [`0923b27`](https://github.com/wholeearthlabs/realreel-c2pa/commit/0923b27448bc4a18be21ff8b1750f213b8b090be) Thanks [@boojamya](https://github.com/boojamya)! - `@sentry/node` 11. Its new defaults that would change our events are off: it would skip a refusal equal to the one before it, add client IPs and request data, and group refusals by call site. Request query strings are no longer sent.

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`1f8c9e6`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1f8c9e6e609b82d99db149c12b060107fc83a679) Thanks [@boojamya](https://github.com/boojamya)! - Uploads can timestamp the capture they were made from. The verifier takes its definition of a timestamp Update Manifest from trust-core, so a parent that isn't one is refused as an edited capture (`SIGNATURE_INVALID`), whatever kept it from matching.

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`096cb13`](https://github.com/wholeearthlabs/realreel-c2pa/commit/096cb130c57db44a3b684eebaca43ec68ed6f061) Thanks [@boojamya](https://github.com/boojamya)! - The revocation check on third-party captures tells a fetched OCSP answer from one the file carries by comparing the offline and online reads, instead of by a label that c2pa-rs 0.92 removes. A capture that carries its own answer, stapled or in a certificate-status assertion, is refused.

- [#153](https://github.com/wholeearthlabs/realreel-c2pa/pull/153) [`0be9f4d`](https://github.com/wholeearthlabs/realreel-c2pa/commit/0be9f4ded9c218b5c1721ad19ef3097f71c995f7) Thanks [@boojamya](https://github.com/boojamya)! - The saved manifest records which manifests an upload or an Update Manifest timestamped. The timestamp tokens are still left out.

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`7923a66`](https://github.com/wholeearthlabs/realreel-c2pa/commit/7923a660964ffce1c8a5c6a58332babff1af69dd) Thanks [@boojamya](https://github.com/boojamya)! - Sentry events name the uploader, storage path, ETag, file type, size and location level of a failed request.

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`41a5142`](https://github.com/wholeearthlabs/realreel-c2pa/commit/41a51424b1e15cbb4c82ba2d412fb14803cf9a13) Thanks [@boojamya](https://github.com/boojamya)! - Trust roots for signers and for timestamps load as separate c2pa-rs anchors, which c2pa-rs 0.91.9 and later needs to trust any timestamp. Verdicts on the current engine don't change. The C2PA TSA Trust List gains Samsung's root.
- Updated dependencies [[`72625ad`](https://github.com/wholeearthlabs/realreel-c2pa/commit/72625ada0562e1442984a0c0943ca7ec9436af9f), [`729a017`](https://github.com/wholeearthlabs/realreel-c2pa/commit/729a01757ff0b7b58919353f71dc9d5bef1042d4), [`1f8c9e6`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1f8c9e6e609b82d99db149c12b060107fc83a679), [`41a5142`](https://github.com/wholeearthlabs/realreel-c2pa/commit/41a51424b1e15cbb4c82ba2d412fb14803cf9a13), [`ee6235c`](https://github.com/wholeearthlabs/realreel-c2pa/commit/ee6235cc5e893e06c2c80a010070b2014c5d744a)]:
  - @realreel/c2pa-trust-core@0.12.0

## 0.15.0

### Minor Changes

- [#137](https://github.com/wholeearthlabs/realreel-c2pa/pull/137) [`cf4fc27`](https://github.com/wholeearthlabs/realreel-c2pa/commit/cf4fc270727ef27b22c1dfb042c66d1b335877ff) Thanks [@boojamya](https://github.com/boojamya)! - Verified TLS to the database. The Postgres client set no `ssl` option, so postgres.js connected without TLS and the revocation lookup crossed the network in plain text. The new `DATABASE_CA_CERT` setting takes the database server's CA (Supabase: `prod-ca-2021.crt`), and the connection runs TLS verify-full. A remote database without it fails startup; one on this machine needs nothing. **Set `DATABASE_CA_CERT` on the service before deploying this image** (see `DEPLOY.md`), or the startup probe fails. The readiness probe now logs its database error. `ocsp-leaf` 0.3.0 applies the same rule.

### Patch Changes

- [#135](https://github.com/wholeearthlabs/realreel-c2pa/pull/135) [`725db87`](https://github.com/wholeearthlabs/realreel-c2pa/commit/725db87c307c442be8bd8aaa3d188dcff5012875) Thanks [@dependabot](https://github.com/apps/dependabot)! - `fastify` 5.12.7 → 5.12.8, `google-auth-library` 11.3.1 → 11.3.4, `cbor-x` 1.6.7 → 1.6.9.

## 0.14.1

### Patch Changes

- [#128](https://github.com/wholeearthlabs/realreel-c2pa/pull/128) [`56c724a`](https://github.com/wholeearthlabs/realreel-c2pa/commit/56c724a4964b1c51cdb87f6ce22e0ee9344b1e84) Thanks [@boojamya](https://github.com/boojamya)! - `@sentry/node` 10.76.2 → 10.78.0.

- [#130](https://github.com/wholeearthlabs/realreel-c2pa/pull/130) [`62f1465`](https://github.com/wholeearthlabs/realreel-c2pa/commit/62f1465fc3e4d392725d84b9a090dac63572ac16) Thanks [@boojamya](https://github.com/boojamya)! - The `/verify` bearer check keys on the matched route, so every request the handler serves needs the shared secret.

## 0.14.0

### Minor Changes

- [#119](https://github.com/wholeearthlabs/realreel-c2pa/pull/119) [`9f7ab6a`](https://github.com/wholeearthlabs/realreel-c2pa/commit/9f7ab6aa373832566b19097c86adb2ef23e5a326) Thanks [@boojamya](https://github.com/boojamya)! - RealReel no longer trusts its pre-conformance hierarchy ("RealReel Root CA"). The `realreel-legacy` `TRUSTED_ISSUERS` entry and its verifier source are removed, and the client trust-anchor bundle is regenerated without the root. A capture or upload signed under it, whose leaf organization is the bare "RealReel", no longer routes to a trusted source and rejects as `UNTRUSTED_ISSUER`. Enrollments moved to the v2 hierarchy in September 2026, and no upload has been legacy-signed since.

### Patch Changes

- [#120](https://github.com/wholeearthlabs/realreel-c2pa/pull/120) [`de1e99c`](https://github.com/wholeearthlabs/realreel-c2pa/commit/de1e99c14201696b1385337956da36455d3e67d9) Thanks [@boojamya](https://github.com/boojamya)! - The C2PA TSA Trust List is refreshed to upstream as of 2026-10-29, adding eight certificates: Snowball (ECC P-384 root and TSA ICA), Encypher (2026 root and TSA issuing CA), TrustAsia (RSA and ECC roots), Castlabs (ECC P-384 root) and NETLOCK (ECC TSA G2 CA 1). Timestamps from these TSAs now validate as trusted. The client trust-anchor bundle is regenerated.

- [#112](https://github.com/wholeearthlabs/realreel-c2pa/pull/112) [`e2cb596`](https://github.com/wholeearthlabs/realreel-c2pa/commit/e2cb59652c71ab714e56df063e61f845abf370cb) Thanks [@boojamya](https://github.com/boojamya)! - The C2PA TSA Trust List's maintenance note in `trust-sources.yaml` now points at the weekly upstream drift check (`make verify-tsa-list`) and the refresh steps in `OPERATIONS.md`.
- Updated dependencies [[`de1e99c`](https://github.com/wholeearthlabs/realreel-c2pa/commit/de1e99c14201696b1385337956da36455d3e67d9), [`9f7ab6a`](https://github.com/wholeearthlabs/realreel-c2pa/commit/9f7ab6aa373832566b19097c86adb2ef23e5a326)]:
  - @realreel/c2pa-trust-core@0.11.0

## 0.13.1

### Patch Changes

- [#115](https://github.com/wholeearthlabs/realreel-c2pa/pull/115) [`4fbfd96`](https://github.com/wholeearthlabs/realreel-c2pa/commit/4fbfd96c2f2a438b0aa4e5a85c665a928cc3f52a) Thanks [@boojamya](https://github.com/boojamya)! - A capture resolves to its trust source only when the signer's organization equals the source's `issuerMatch` exactly, matching `findTrustedIssuer`. The OCSP re-check of a third-party capture may contact only that capture's own source's responders, not every source's.
- Updated dependencies [[`4fbfd96`](https://github.com/wholeearthlabs/realreel-c2pa/commit/4fbfd96c2f2a438b0aa4e5a85c665a928cc3f52a)]:
  - @realreel/c2pa-trust-core@0.10.0

## 0.13.0

### Minor Changes

- [#97](https://github.com/wholeearthlabs/realreel-c2pa/pull/97) [`cc3f1f3`](https://github.com/wholeearthlabs/realreel-c2pa/commit/cc3f1f33c5e8e3e035c69483ca353c653b03fd47) Thanks [@boojamya](https://github.com/boojamya)! - ProofMode's iOS and Android camera apps join the trust list as a wrap-mode capture source: a `proofmode` `TRUSTED_ISSUERS` entry (O "Proofmode Reality Systems LLC", CNs "Proofmode for iOS" and "Proofmode for Android") and a matching `wrap_parent_only` source anchored at the Trufo C2PA Root CA (2025, ECC P384), with Trufo's OCSP responder `https://ocsp.trufo.ai`. The client trust-anchor bundle is regenerated.

  `TrustedIssuer.commonNameMatch` now also takes a list, and the new `matchesCommonName` export is the one check `findTrustedIssuer` and the verifier's dispatcher share. Code that reads `commonNameMatch` directly must handle `readonly string[]`.

- [#99](https://github.com/wholeearthlabs/realreel-c2pa/pull/99) [`f25ee9b`](https://github.com/wholeearthlabs/realreel-c2pa/commit/f25ee9bbae17eedd4453eed2dd4ef3d1149f4790) Thanks [@boojamya](https://github.com/boojamya)! - The verifier's engine moves to `@contentauth/c2pa-node` 0.9.10 (c2pa-rs 0.91.3), and the crJSON harness to `c2patool` 0.28.2 (c2pa-rs 0.91.2), now downloaded from `contentauth/c2patool`.

  - Network revocation accepts an OCSP answer only from a responder whose certificate carries OCSP signing and chains to the anchor pool, which narrows forging a `good` answer on the path to the responder to holders of an OCSP-signing key under a pooled root.
  - c2pa-rs 0.91 files a stapled response's `notRevoked` as `success`. The parent revocation gate now counts only a fetched answer (`url` `OCSP_RESPONSE`), so a staple still never satisfies it.
  - The trust check now requires every certificate in the chain to be valid at signing time, and c2pa-rs logs it before the certificate profile. An expired signer therefore reads `untrusted` and then `expired`; the classifier still maps that pair to `CERT_EXPIRED`.
  - c2pa-rs 0.91 files an OCSP `unknown` answer as informational, so it now rejects as retryable `VERIFIER_UNAVAILABLE` instead of `UNTRUSTED_ISSUER`.
  - Trust settings use the c2pa-rs 0.91 `trust.anchors[]` shape.

### Patch Changes

- [#104](https://github.com/wholeearthlabs/realreel-c2pa/pull/104) [`6b356a3`](https://github.com/wholeearthlabs/realreel-c2pa/commit/6b356a3e61ba57fbbe4a219640e6020007cd5380) Thanks [@boojamya](https://github.com/boojamya)! - Accept every signing-certificate EKU c2pa-rs allows by default, including C2PA claim signing and document signing. A capture leaf carrying only those, such as ProofMode's, previously failed as `signingCredential.invalid`.

- [#105](https://github.com/wholeearthlabs/realreel-c2pa/pull/105) [`ad7c75a`](https://github.com/wholeearthlabs/realreel-c2pa/commit/ad7c75a2a8f04e2586650f3917dbcf13d4960998) Thanks [@boojamya](https://github.com/boojamya)! - A `CERT_EXPIRED` about a signature other than this upload's own (the photo's capture or timestamp manifest) now has a detail starting `capture: `, so the app can say retrying won't help instead of re-enrolling.

- [#97](https://github.com/wholeearthlabs/realreel-c2pa/pull/97) [`cc3f1f3`](https://github.com/wholeearthlabs/realreel-c2pa/commit/cc3f1f33c5e8e3e035c69483ca353c653b03fd47) Thanks [@boojamya](https://github.com/boojamya)! - The verifier no longer sends the `location_display_leak` Sentry warning. It fired when a precise upload's signed assertion carried GPS its file bytes lacked. That is harmless (a non-precise case is already rejected by the declared-level check) and now expected, for videos whose location comes from the capture's signed metadata. Both location-privacy rejects are unchanged.

- [#101](https://github.com/wholeearthlabs/realreel-c2pa/pull/101) [`c3f3294`](https://github.com/wholeearthlabs/realreel-c2pa/commit/c3f329492d35ecfc5ff1d72b452fa607049286bd) Thanks [@boojamya](https://github.com/boojamya)! - Harden the parent gate: a failure recorded in the parent's ingredient report is rejected as the same failure found live would be, unless it is the parent's own `signingCredential.untrusted` or `.expired` and the verifier's own validation trusts that parent. An interposed timestamp Update Manifest must be signed under a RealReel trust source. The reject detail no longer echoes the recorded explanation.

- [#102](https://github.com/wholeearthlabs/realreel-c2pa/pull/102) [`e008db4`](https://github.com/wholeearthlabs/realreel-c2pa/commit/e008db415dd632a165875c9463a726ef213a2bff) Thanks [@dependabot](https://github.com/apps/dependabot)! - Runtime dependency updates: `fastify` 5.12.5 → 5.12.7, `cbor-x` 1.6.6 → 1.6.7 and `google-auth-library` 11.2.0 → 11.3.1.

  fastify 5.12.6 fixes GHSA-389g-gv7q-r4x8 (header `propertyNames` case normalization); the verifier declares no header schema. cbor-x 1.6.7 rejects malformed CBOR it used to report as truncated, which only tightens the App Attest assertion decode. google-auth-library 11.3 nests gaxios 8; it only mints the Play Integrity token, and a token failure still rejects as retryable `VERIFIER_UNAVAILABLE`.

- Updated dependencies [[`ad7c75a`](https://github.com/wholeearthlabs/realreel-c2pa/commit/ad7c75a2a8f04e2586650f3917dbcf13d4960998), [`c3f3294`](https://github.com/wholeearthlabs/realreel-c2pa/commit/c3f329492d35ecfc5ff1d72b452fa607049286bd), [`cc3f1f3`](https://github.com/wholeearthlabs/realreel-c2pa/commit/cc3f1f33c5e8e3e035c69483ca353c653b03fd47)]:
  - @realreel/c2pa-trust-core@0.9.0

## 0.12.3

### Patch Changes

- [#82](https://github.com/wholeearthlabs/realreel-c2pa/pull/82) [`d5407a2`](https://github.com/wholeearthlabs/realreel-c2pa/commit/d5407a2aa3ca6938eeacefef4e4b43226fc4cfd1) Thanks [@boojamya](https://github.com/boojamya)! - Runtime dependency updates: `pino` 10.3.1 → 10.4.0, `@sentry/node` 10.70.0 → 10.76.2 and `google-auth-library` 11.1.0 → 11.2.0. Transitively, OpenTelemetry `core` / `resources` / `sdk-trace(-base)` 2.10 → 2.12 and `import-in-the-middle` 3.3.3 → 3.5.2; Sentry's `@apm-js-collab` code transformer, `meriyah` and `astring` leave the image.

- [#84](https://github.com/wholeearthlabs/realreel-c2pa/pull/84) [`686bcb2`](https://github.com/wholeearthlabs/realreel-c2pa/commit/686bcb2f4dbde3ac09fa6cc46778936d0386127d) Thanks [@boojamya](https://github.com/boojamya)! - Harden the TSA name lifted into `signature_info.timestamp_authority`. Any `, trust list: <uri>` suffix is now stripped whatever the code; c2pa-rs 0.91 appends one to a trusted time-stamp's explanation, which reaches the name once the verifier's own engine moves to 0.91 ([#77](https://github.com/wholeearthlabs/realreel-c2pa/issues/77)). Control bytes and unpaired surrogates are also removed from the attacker-influenced CN, because postgres jsonb rejects NUL and lone surrogates and the upload's INSERT would fail.

## 0.12.2

### Patch Changes

- [#73](https://github.com/wholeearthlabs/realreel-c2pa/pull/73) [`eeea607`](https://github.com/wholeearthlabs/realreel-c2pa/commit/eeea607de37e05b786fd6aed8e33092b71765b67) Thanks [@boojamya](https://github.com/boojamya)! - Security updates to runtime dependencies: `fastify` 5.12.1 → 5.12.5 (GHSA-9q9j-q6p8-xq58, GHSA-hwr6-493r-vm6h, GHSA-p68q-wchp-6fh7, GHSA-667r-xxjv-c9mm, GHSA-4mh8-r7rc-xpvc), with its `find-my-way` 9.9.0 and `fast-uri` 3.1.8 / 4.2.1, and `brace-expansion` 1.1.21. Also `google-auth-library` 11.1.0, `cbor-x` 1.6.6 and `yaml` 2.9.1.

## 0.12.1

### Patch Changes

- [`82d4dc5`](https://github.com/wholeearthlabs/realreel-c2pa/commit/82d4dc5596006c379547aba0a401e63f40e27b62) Thanks [@boojamya](https://github.com/boojamya)! - Stop Sentry's Fastify integration from reporting every `VerifyError` a second time as an unhandled, error-level exception. Fastify runs the SDK's `onError` hook before the verifier's own error handler, so the reply status is still 200 when the SDK's default filter looks at it, and each routine 422 rejection also surfaced as a high-priority issue next to the structured `verify_error.<CODE>` message. The integration now receives a `shouldHandleError` that skips `VerifyError`; every other throw still reports as the 500 it becomes.

## 0.12.0

### Minor Changes

- [`75f462b`](https://github.com/wholeearthlabs/realreel-c2pa/commit/75f462b668d8347eda4b8ce0762776c358c62c58) Thanks [@boojamya](https://github.com/boojamya)! - OCSP revocation for wrap-mode parents. A third-party capture (Pixel) has no row in the issued-certificates ledger, so until now a capture signed with a certificate its vendor had revoked — the public Pixel forgery is one — passed the Stage 1 checks. Each trust source can now declare `revocation: { ocsp_hosts }` in `trust-sources.yaml`; the Pixel entry names `http://c2pa-ocsp.pki.goog`, the responder its leaf certificates publish.

  The union of every source's `ocsp_hosts` is handed to c2pa-rs as `core.allowed_network_hosts` on every read — the whole of the engine's outbound allow-list, empty when nothing is declared, which blocks every request — and `verify.ocsp_fetch` turns on only when the new `NETWORK_REVOCATION` env var is `true` and a responder is declared. Production must set the variable explicitly to `true` or `false` (the `ATTESTATION_REQUIRED` rule), and must set it on the service before deploying this image: the deploy keeps the existing env, and an image booting without it fails the startup probe. Elsewhere it defaults to off, so tests, local runs and the crJSON conformance harness make no network request.

  Policy: `signingCredential.ocsp.revoked` (and `.unknown`) anywhere in the store's `validation_status` maps to `UNTRUSTED_ISSUER`, `category: ocsp` — not `KEY_REVOKED`, which makes the app discard the uploader's own key. For a source that declares responders, the profile requires the responder's `notRevoked` answer in the `success` bucket of the capture's own ingredient row (located by `ingredientAssertionURI`; the active manifest's codes are never consulted, and a response stapled into the manifest files as `informational`, so it is not evidence) and otherwise rejects as retryable `VERIFIER_UNAVAILABLE`, `category: ocsp`, naming the bucket and codes it saw. The read is two-pass: the asset is parsed offline and run through every structural gate first, and only a wrap whose capture source declares responders is then parsed a second time with OCSP fetch on — c2pa-rs queries a responder for every claim it parses before any policy, so an uploaded store never drives requests before it has proved to be a valid wrap, and native uploads never reach the network. The gate runs last among the structural checks and ahead of every datastore read. c2pa-rs's HTTP client has no timeout, so the OCSP read is bounded at 10 s. RealReel's own certificates are never checked over the network; the loader refuses a `revocation` block on a `realreel`-profile source, and refuses unknown keys in the block.

  On the pinned engine (c2pa-rs 0.90.22) only the leaf certificate is queried and the responder's certificate is not chained to a trust anchor, so a party on the path to the responder could forge a `good` answer; c2pa-rs 0.91 closes both ([#2615](https://github.com/wholeearthlabs/realreel-c2pa/issues/2615), [#2542](https://github.com/wholeearthlabs/realreel-c2pa/issues/2542), [#2616](https://github.com/wholeearthlabs/realreel-c2pa/issues/2616)) and is the next engine bump once a matching `c2patool` ships.

  Docs: `README.md` (onboarding: read the AIA OCSP host off a vendor sample leaf), `DEPLOY.md` (`NETWORK_REVOCATION`, deploy ordering), `OPERATIONS.md` (responder-outcome table, the residual), `TRUST_ARCHITECTURE.md`. The verifier logs its effective network posture at startup.

- [`1a7da64`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1a7da64bb6af0379655a2d456b380f4cc8c2c18c) Thanks [@boojamya](https://github.com/boojamya)! - Enforce the Play Integrity `requestHash` binding on Android Stage 2 uploads. The verifier rebuilds `base64url(SHA256(challenge || signing-key SPKI))` from the manifest's challenge and the enrollment-stored public key, and requires the decoded token's `requestDetails.requestHash` to equal it (constant-time compare). A token whose hash is missing or differs is rejected as `ATTESTATION_INVALID`. An Android Stage 2 row with no stored public key is also rejected as `ATTESTATION_INVALID`, in strict and lenient mode alike (the same rule the iOS App Attest path already applies); such rows only occur for revoked keys, which reject earlier. Until now the challenge lived only outside the token, so any fresh token for the package could be paired with any key's nonce. The Android module has sent this binding since photo-attest 0.1.0, so no app change is needed. Lenient mode (no Play Integrity config) still skips the Google decode and therefore the hash check.

### Patch Changes

- [`6f3468d`](https://github.com/wholeearthlabs/realreel-c2pa/commit/6f3468d29d2f164143a64130f99890a460624c67) Thanks [@boojamya](https://github.com/boojamya)! - Runtime dependency bumps: `@contentauth/c2pa-node` 0.9.1 → 0.9.7 and `@contentauth/c2pa-types` 0.7.3 → 0.7.4. The embedded engine moves from c2pa-rs 0.90.15 to 0.90.22, and the crJSON harness's `c2patool` moves with it, 0.27.15 → 0.27.22, so the validator and the engine stay on the same c2pa-rs patch (`ci.yml`, the Dockerfile's `crjson-harness` stage, `ENGINE_C2PA_RS`, the pin test and the `CRJSON_HARNESS.md` table). The regenerated goldens differ only in `jsonGenerator.version`; no validation result moved.

  The seven intervening c2pa-rs releases are backports: ingredient manifest-label collision handling (spec 2.4 §18.16.12, 0.90.19), the BMFF Merkle-map chunk-index overflow guard (0.90.16), the update-manifest / local_id / JPEG XL / resource-path hardening merged as [#2579](https://github.com/wholeearthlabs/realreel-c2pa/issues/2579) (0.90.17), and the v3-ingredient serializer change of [#2429](https://github.com/wholeearthlabs/realreel-c2pa/issues/2429) (0.90.16), which does not yet lift the crJSON co-presence limitation recorded in `crjson-harness.test.ts` — only its error text changed. ZIP support (0.90.20) is new surface the MIME allowlist keeps off the verify path.

  Not taken: c2pa-node 0.9.8 (c2pa-rs 0.91.0, 2026-09-21). It carries the online-OCSP corrections (responder authorization [#2542](https://github.com/wholeearthlabs/realreel-c2pa/issues/2542)/[#2616](https://github.com/wholeearthlabs/realreel-c2pa/issues/2616), issuing-CA revocation via AIA [#2615](https://github.com/wholeearthlabs/realreel-c2pa/issues/2615), status-kind classification [#2620](https://github.com/wholeearthlabs/realreel-c2pa/issues/2620)) and follows HTTP redirects with the allow-list re-checked per hop ([#2433](https://github.com/wholeearthlabs/realreel-c2pa/issues/2433); 0.90.x does not follow them at all), but no `c2patool` release embeds 0.91.0 yet, and the harness requires both sides on one c2pa-rs minor. Move to it once `c2patool` ships a 0.91 build.

  c2pa-node 0.9.6 deprecates the raw settings string in favour of `Context` (no runtime warning). The verifier keeps the string: the same document is handed to `c2patool --settings` by the harness.

- Updated dependencies [[`75f462b`](https://github.com/wholeearthlabs/realreel-c2pa/commit/75f462b668d8347eda4b8ce0762776c358c62c58)]:
  - @realreel/c2pa-trust-core@0.8.1

## 0.11.0

### Minor Changes

- [`c188cc5`](https://github.com/wholeearthlabs/realreel-c2pa/commit/c188cc540aa7f6f83492522799ee1f10b3981083) Thanks [@boojamya](https://github.com/boojamya)! - Refuse generative-AI provenance, whoever signed it. trust-core adds `findGenerativeAiSource` / `GENERATIVE_AI_SOURCE_TYPES` (`policies/generative-ai`) and the `AI_GENERATED` verify-error code; the verifier runs the scan over the active manifest and every manifest it references (nested `related` sub-actions included) ahead of issuer resolution, so a trusted camera's AI output and a foreign generator's both reject as `AI_GENERATED` rather than a trust or structure code. The IPTC terms that count are `trainedAlgorithmicMedia` and `compositeWithTrainedAlgorithmicMedia`; camera pipelines (`computationalCapture`, `algorithmicallyEnhanced`) do not.

### Patch Changes

- [`dceb200`](https://github.com/wholeearthlabs/realreel-c2pa/commit/dceb200f378b4587f59676641cc50c123fa14b6f) Thanks [@boojamya](https://github.com/boojamya)! - Runtime dependency bumps: `@contentauth/c2pa-node` 0.8.3 → 0.9.1 and `fastify` 5.12.0 → 5.12.1.

  The c2pa-node bump moves the embedded engine from c2pa-rs 0.90.5 to 0.90.15 — the same c2pa-rs the pinned `c2patool` 0.27.15 already runs. The crJSON harness's engine cross-check has been comparing a 0.90.5 engine against a 0.90.15 serializer and asserting only that the minor matched; the two sides are now the same patch, so agreement means the same code rather than the same minor. `ENGINE_C2PA_RS` (`src/harness/crjson.ts`), the pin test and the `CRJSON_HARNESS.md` version table move with it. c2patool, `ci.yml` and the Dockerfile are unchanged.

  The ten intervening c2pa-rs releases are hardening and validation fixes, several on paths the verifier depends on: `inputTo` ingredients are now validated against manifest tampering (0.90.12), which is the relationship the force-wrap model puts a foreign parent in; deep recursion in update manifests with parent cycles (0.90.15) and exponential re-verification of diamond `inputTo` graphs (0.90.14) are both bounded; an out-of-range `GeneralizedTime` no longer panics (0.90.11). 0.90.9 adds a read path for c2md JUMBF-data manifests — new surface, but `verify()` gates on the jpeg/isobmff MIME allowlist before an asset reaches a handler.

  No API change: `Reader` is identical between the two versions. `createTrustSettings` and `settingsToJson` moved into the new `@contentauth/c2pa-utilities` and are re-exported from c2pa-node's index, and `settingsToJson` still serializes exactly as before, so `buildVerifierSettings` produces the same `trust_anchors` / `verify_trust_list` / `remote_manifest_fetch` / `ocsp_fetch` document. c2pa-node 0.9.0 also added a `resolveSettings` entry point that fetches URL-valued trust settings over the network; the verifier does not call it, and `verify.ts` now says why. The Reader's new asset-size guard caps at 10 GB, well above the 512 MiB `MAX_ASSET_MIB` ceiling.

  fastify 5.12.1 is a security release: GHSA-3m5p-2c4r-xxw2 (X-Forwarded-\* spoofing under a numeric `trustProxy` hop count) does not apply — the verifier never sets `trustProxy` — and GHSA-w2qp-rph6-63g4 is a schema-validation bypass for root primitive coercion, which no verifier route schema uses.

  The `vitest`, `@changesets/cli` and `expo-modules-core` bumps in this group are devDependencies and carry no changeset.

- Updated dependencies [[`c188cc5`](https://github.com/wholeearthlabs/realreel-c2pa/commit/c188cc540aa7f6f83492522799ee1f10b3981083)]:
  - @realreel/c2pa-trust-core@0.8.0

## 0.10.3

### Patch Changes

- [`639a4dd`](https://github.com/wholeearthlabs/realreel-c2pa/commit/639a4dda3558da746aab9a0da6bc2756dfd4228a) Thanks [@boojamya](https://github.com/boojamya)! - Regenerate the device fixtures on a post-cutover production build (app 0.1.6): `realreel-uploaded.jpg` (now exercising `c2pa.orientation` + the signed general locationLabel), `realreel-drained.jpg`, and a matched `pixel-og.jpg`/`pixel-uploaded.jpg` pair (Ultra HDR parent). Deletes the retired-action test shims and the drained-fixture schema special case. The crJSON harness now serializes with canonical key order — c2pa-rs emits flattened maps (`claim_generator_info` vendor fields) in per-invocation hash order, which broke byte-determinism.

## 0.10.2

### Patch Changes

- [#48](https://github.com/wholeearthlabs/realreel-c2pa/pull/48) [`15521cb`](https://github.com/wholeearthlabs/realreel-c2pa/commit/15521cb9ea04ffaf35105ba1c5de3ed13b71fd1e) Thanks [@boojamya](https://github.com/boojamya)! - Drop the four unused `@peculiar/*` dependencies: `@peculiar/asn1-android`, `@peculiar/asn1-schema` and `@peculiar/asn1-x509` (runtime) plus `@peculiar/x509` (dev).

  Nothing imports them. They arrived with the initial OSS migration and no TypeScript file in the repo's history has ever referenced one — the verifier reads certificate and attestation structure through `c2pa-node` and the trust-core helpers, and the Android `KeyDescription` parsing that would want them lives in `ca/`, which is Deno and resolves `pkijs`/`asn1js` through its own pinned import map.

  Removing them takes 19 packages out of the tree — 8 of them (`@peculiar/asn1-android`, `-schema`, `-x509`, `@peculiar/utils`, `asn1js`, `pvtsutils`, `pvutils`, `tslib`) off the runtime graph and so out of the shipped image. That also retires an unattested link: `@peculiar/asn1-*` 2.9.0 published without the npm provenance attestation 2.8.0 carried, so the image stopped shipping attested copies of those three at the previous release.

  No behavior change — the removed packages were never loaded.

- [#41](https://github.com/wholeearthlabs/realreel-c2pa/pull/41) [`1d2cd3d`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1d2cd3d00730c294e7d13f732815f630076ef223) Thanks [@dependabot](https://github.com/apps/dependabot)! - Runtime dependency bumps: `fastify` 5.11.3 → 5.12.0, `@sentry/node` 10.69.0 → 10.70.0, `google-auth-library` 11.0.0 → 11.0.2, and `@peculiar/asn1-android` / `@peculiar/asn1-x509` 2.8.0 → 2.9.0 (pulling `@peculiar/asn1-schema` 2.9.0).

  None of it touches a trust decision. fastify 5.12.0 adds the `Reply.prototype.mediaType` getter and makes `reply.removeHeader()` clear the header off the raw response too — the verifier calls neither, and `/verify` never reads `Content-Type`. `google-auth-library` 11.0.2 is a transitive-dependency refresh on the Play Integrity path. `@sentry/node` 10.70.0 is Cloudflare/Solid fixes plus MCP SDK v2 support, none of it on the Node request path.

  The `@peculiar/asn1-*` packages are declared but imported nowhere in the verifier. 2.9.0 is additive upstream (`RelativeObjectIdentifier`, RFC 9925 `id-alg-unsigned`) on top of a TypeScript 7 / oxlint toolchain migration — and that migration also dropped their npm provenance attestation, which 2.8.0 carried. Nothing loads them, so there is no execution risk, but the image still ships them: worth deleting the three outright rather than carrying an unattested chain.

  `tsx` and the expo devDependency bumps in this group carry no changeset — the image installs with `--omit=dev` and no published build output moves.

## 0.10.1

### Patch Changes

- [`81ad36b`](https://github.com/wholeearthlabs/realreel-c2pa/commit/81ad36b40ca1c02928853530667cc6ba7bbec5e4) Thanks [@boojamya](https://github.com/boojamya)! - Accept the retired pre-spec-2.4 action spellings transitionally, so the v0.2 cutover doesn't have to be a flag day.

  `REALREEL_UPLOAD_ALLOWED_ACTIONS` now also contains `c2pa.rotated` and `c2pa.resized` (via a separate `TRANSITIONAL_RETIRED_UPLOAD_ACTIONS` set, so deleting them later is one edit). Nothing emits them — the emit side moved to `c2pa.orientation` and `c2pa.resized.proportional` in the previous release.

  Without this the cutover is mutually exclusive in both directions: a pre-cutover build's uploads carry the retired names and a post-cutover verifier rejects them, while a post-cutover build's uploads carry the new names and a pre-cutover verifier rejects those. Since every photo upload is downscaled, that is effectively every upload — and a staged store rollout keeps both generations in the field at once, so whichever side moves first breaks the other population. Accepting both lets the verifier deploy and the app release happen independently.

  This widens a RealReel ingestion-policy allowlist, not a trust decision: chain validation, revocation, the force-wrap gate and Stage-2 attestation are untouched, and the retired names are exactly what the currently trusted production builds already emit.

  Delete `TRANSITIONAL_RETIRED_UPLOAD_ACTIONS` (and redeploy the verifier) once no pre-cutover build is still uploading. The verifier's `policy.test.ts` has two cases marked to flip back to rejections at that point.

- Updated dependencies [[`81ad36b`](https://github.com/wholeearthlabs/realreel-c2pa/commit/81ad36b40ca1c02928853530667cc6ba7bbec5e4)]:
  - @realreel/c2pa-trust-core@0.7.1

## 0.10.0

### Minor Changes

- [#44](https://github.com/wholeearthlabs/realreel-c2pa/pull/44) [`1dbadcb`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1dbadcb0ee74747521309ae68bb8740e29f12985) Thanks [@boojamya](https://github.com/boojamya)! - C2PA Conformance Program v0.2 / Content Credentials 2.4 signer cutover. Every manifest photo-attest emits changes shape; the trust-core Stage-2 action allowlist changes with it, so the two land together and the app's upload path (which emits the actions) must move in the same release.

  photo-attest (both platforms, lockstep):

  - `claim_generator_info.specVersion = "2.4.0"` on every manifest (capture, upload, timestamp Update Manifest). SemVer form per spec 2.4 §10.2.2; the Conformance Program requires the key and requires it to match the CPL record.
  - Every assertion this module authors — `c2pa.actions.v2`, `c2pa.metadata`, `org.realreel.capture` / `.upload` / `.app_attest` / `.play_integrity` — is now a **created** assertion (`created_assertions`), attributed to the signer. Previously all of them landed in `gathered_assertions` (c2pa-rs's default), which spec 2.4 §10.2.2 defines as "not sourced from the claim generator", and §18.15.2 now requires the actions assertion in `created_assertions` outright. Builder-generated assertions (parent ingredient, claim + ingredient thumbnails, drain `c2pa.time-stamp`) are routed the same way through `builder.created_assertion_labels`. Android Stage 1 threads the sign settings into the builder context like the other paths, so both platforms and all three manifest kinds agree.
  - `allActionsIncluded: true` on every actions assertion (Program v0.2 makes the field mandatory). Stage 1 now authors an explicit `c2pa.actions.v2` entry that c2pa-rs prepends `c2pa.created` into. This is a signed claim of completeness — see the `Stage2Action` docs for what it commits the upload path to.
  - Stage-2 action vocabulary: `c2pa.rotated` → **`c2pa.orientation`** (the old name was never a pre-defined action and is not entity-namespaced); `c2pa.resized` → **`c2pa.resized.proportional`** (spec 2.4, non-editorial, exempt from `digitalSourceType`); new **`c2pa.edited.metadata`** with an entity-namespaced `org.realreel.removed` list for file-level metadata the upload path removed (GPS strip, re-encode losses). `c2pa.orientation` and `c2pa.trimmed` carry a required `digitalSourceType` (`DigitalSourceTypeUri`), which native copies through; `DIGITAL_SOURCE_TYPE_DIGITAL_CAPTURE` is exported as the fallback value.
  - iOS: the Stage-1 video `c2pa.metadata` assertion now signs the camera optics Apple's Camera writes on the VIDEO TRACK (`exifEX:LensModel`, `exif:FNumber`, `exif:FocalLengthIn35mmFilm`), which the upload transcode otherwise destroys. iOS-only by construction (Android captures carry no track-level optics); documented divergence.

  trust-core: `REALREEL_UPLOAD_ALLOWED_ACTIONS` is now `c2pa.opened`, `c2pa.orientation`, `c2pa.resized.proportional`, `c2pa.transcoded`, `c2pa.trimmed`, `c2pa.redacted`, `c2pa.edited.metadata`. Hard cutover — the retired spellings are rejected.

  verifier (deploys with this release): enforces the new allowlist. Uploads signed by a pre-cutover app build are rejected with `SIGNATURE_INVALID` (pre-launch hard cutover; coordinate the deploy with the app release). The committed device-signed fixtures predate the cutover; their suites re-admit the retired names at the test boundary only, to be deleted at the fixture regeneration pass.

### Patch Changes

- Updated dependencies [[`1dbadcb`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1dbadcb0ee74747521309ae68bb8740e29f12985)]:
  - @realreel/c2pa-trust-core@0.7.0

## 0.9.0

### Minor Changes

- [`aa7aee0`](https://github.com/wholeearthlabs/realreel-c2pa/commit/aa7aee03a3a8dbaae2f3ff7b399ef02355069f37) Thanks [@boojamya](https://github.com/boojamya)! - Remove `c2pa.cropped` from the Stage-2 action allowlist, the content-hash extent set, and the `Stage2Action` union. The app never emits it, and an allowlisted-but-unemitted action is free attack surface — a declared crop could trim away the telltale edges of a recaptured scene. Any Stage 2 manifest declaring a crop now hard-rejects (`SIGNATURE_INVALID`); no published manifest ever carried the action, so no stored media or `content_hash` is affected.

### Patch Changes

- [#39](https://github.com/wholeearthlabs/realreel-c2pa/pull/39) [`5d1ce6a`](https://github.com/wholeearthlabs/realreel-c2pa/commit/5d1ce6ab31ebfe24d12b0ceb9ce3df1c243ca4ce) Thanks [@dependabot](https://github.com/apps/dependabot)! - Update the C2PA engine: `@contentauth/c2pa-node` 0.8.0 → 0.8.3 and `@contentauth/c2pa-types` 0.7.2 → 0.7.3, which carries `c2pa-rs` 0.90.3 → 0.90.5.

  Unlike the last engine bump, this one is worth a redeploy for the read path rather than the builder: 0.90.4 replaces the `mp4` crate with a hardened native BMFF sample reader (CAI-12277), rejects timed-media BMFF Merkle maps that verify against no track, hardens the ID3 v2.3 frame decoder against integer underflow, and tightens URI checks for (data)boxes reached through redactions; 0.90.5 fixes an integer-underflow panic in `read_desc_box` via a JUMD toggle-driven field-size mismatch. Every one of those is a stricter verdict or a removed panic on attacker-supplied bytes — none relaxes a check. The full verification suite passes unchanged against the real fixture media.

  The published tarball still bundles a single-arch `linux/amd64` prebuilt with a glibc 2.34 floor, so the image's `--platform=linux/amd64` + `--ignore-scripts` + bookworm assumptions are unchanged.

  Also bumps `fastify` 5.11.0 → 5.11.3.

- Updated dependencies [[`aa7aee0`](https://github.com/wholeearthlabs/realreel-c2pa/commit/aa7aee03a3a8dbaae2f3ff7b399ef02355069f37), [`6e533a6`](https://github.com/wholeearthlabs/realreel-c2pa/commit/6e533a644983aeab0354824a646590064b5efc60)]:
  - @realreel/c2pa-trust-core@0.6.0

## 0.8.1

### Patch Changes

- [`5001976`](https://github.com/wholeearthlabs/realreel-c2pa/commit/50019764d14e33aed8e5c752d71fd1bebccb866e) Thanks [@boojamya](https://github.com/boojamya)! - Read GPS from the C2PA 2.x `c2pa.metadata` assertion (with permanent fallback to the deprecated `stds.exif` / `stds.iptc` for pre-cutover app builds and third-party wrap-mode parents), and parse XMP GPSCoordinate strings (`"34,16.8548N"`) in addition to signed decimals. Must be deployed BEFORE any `@realreel/photo-attest` ≥ 0.4.0 signer ships — otherwise the location-privacy backstop hard-rejects precise-location uploads (`LOCATION_PRIVACY_VIOLATION`).

- [#36](https://github.com/wholeearthlabs/realreel-c2pa/pull/36) [`1f21fa6`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1f21fa6bae5a4751ad40d7a0994c448b08d70c81) Thanks [@dependabot](https://github.com/apps/dependabot)! - Update the verifier's server-side dependencies: `@sentry/node` 8.55.2 → 10.69.0, `google-auth-library` 9.15.1 → 11.0.0, and `pino` 9.14.0 → 10.3.1.

  `google-auth-library` v11's only breaking change is raising the floor to Node >= 22, and the image is `node:24-bookworm-slim`. The surface this service uses — `new GoogleAuth({ scopes })` and `getAccessToken(): Promise<string | null | undefined>` — is unchanged from v9, so Play Integrity token decoding is untouched. The v10 churn (the `Request`/`Transporter` overhaul) doesn't reach either call. Worth noting for the deploy: the transitive `gcp-metadata` moves 6.1.1 → 8.1.2, which is the Application Default Credentials path against Cloud Run's metadata server — the one code path the suite mocks rather than exercises. It fails closed (`VERIFIER_UNAVAILABLE`, retryable), never into an attestation bypass.

  `pino` 10 keeps the same default JSON shape (`level`/`time`/`pid`/`hostname`/`msg`), so Cloud Logging field extraction is unaffected. Fastify 5.11 already declares `pino ^9.14.0 || ^10.1.0`, so the bump stays deduped to a single copy.

  `@sentry/node` 10 shrinks rather than grows the image: `@sentry` + `@opentelemetry` together drop from ~68 MB to ~51 MB. `init()` and `captureMessage()` keep their v8 signatures, and both still work from ESM without an `--import` loader — which is how `observability.ts` and the trust loader call them.

  `pino-pretty` 11 → 13 lands alongside this but carries no changeset: it is a dev dependency, and the runtime image installs with `--omit=dev`.

- Updated dependencies [[`bfae840`](https://github.com/wholeearthlabs/realreel-c2pa/commit/bfae840b3c9b62c6dbb80b9f3012d088a454ab63), [`5001976`](https://github.com/wholeearthlabs/realreel-c2pa/commit/50019764d14e33aed8e5c752d71fd1bebccb866e)]:
  - @realreel/c2pa-trust-core@0.5.0

## 0.8.0

### Minor Changes

- [#24](https://github.com/wholeearthlabs/realreel-c2pa/pull/24) [`879959e`](https://github.com/wholeearthlabs/realreel-c2pa/commit/879959e2c84a3b8d4edbdee29010bc3a0323cc2d) Thanks [@dependabot](https://github.com/apps/dependabot)! - Update the C2PA engine: `@contentauth/c2pa-node` 0.5.5 → 0.8.0 and `@contentauth/c2pa-types` 0.4.4 → 0.7.2, which carries `c2pa-rs` 0.89.x → 0.90.0.

  The upstream changes are builder-side (archive-metadata stripping, experimental builder reduction methods, prebuilt-binary distribution fixes) — this service only reads and validates, and the full verification suite passes unchanged against the real fixture media. The `c2pa-rs` bump is the part worth a redeploy: validation behavior lives there.

  The published tarball still bundles a single-arch `linux/amd64` prebuilt with a glibc 2.34 floor, so the image's `--platform=linux/amd64` + `--ignore-scripts` + bookworm assumptions are unchanged.

  Also bumps `fastify` 5.8.5 → 5.11.0, `@peculiar/asn1-android` / `@peculiar/asn1-x509` 2.7.0 → 2.8.0, and `cbor-x` 1.6.4 → 1.6.5.

### Patch Changes

- [#29](https://github.com/wholeearthlabs/realreel-c2pa/pull/29) [`ac8ac9b`](https://github.com/wholeearthlabs/realreel-c2pa/commit/ac8ac9bb98bec927d03994924f88a5d17d852868) Thanks [@boojamya](https://github.com/boojamya)! - Read `signature_info.time` through its declared type instead of a local cast, and type-check the test suite in CI.

  `readSignatureTime` — the input to the cert-validity gate — reached the field via `as { time?: string }` because `SignatureInfoShape` didn't declare it. It does now, so the cast is gone.

  `tsconfig.test.json` was never gated, and five fixtures had drifted from the types they stand in for: `Config` grew `maxAssetBytes`, `TrustConfig` grew `tsaRoots`, `LocationLevel` moved to trust-core, and a fail-closed case deleted a property its inferred type marked required. vitest transpiles with esbuild, which strips types without checking them, so every one of those suites passed green throughout. CI now runs `tsc -p tsconfig.test.json` alongside the src typecheck.

- [#27](https://github.com/wholeearthlabs/realreel-c2pa/pull/27) [`2f86592`](https://github.com/wholeearthlabs/realreel-c2pa/commit/2f8659245eb220a8832914445897a7d6690d4f6e) Thanks [@boojamya](https://github.com/boojamya)! - State the non-shared-`ArrayBuffer` requirement in the App Attest hash helpers' types instead of leaving it implicit.

  `webcrypto.subtle.digest` rejects a view onto a `SharedArrayBuffer` at runtime (`TypeError: ... is a view on a SharedArrayBuffer, which is not allowed`). `sha256` in `src/attestation/pki-node.ts` declared its input as the unparameterised `Uint8Array`, which admits that shape, so the constraint was enforced only by Node — and only at request time. It now takes and returns `Uint8Array<ArrayBuffer>`, and `concat` reports the fresh, never-shared buffer it actually allocates. No cast, no copy, no change to what bytes are hashed.

  This is also what `@types/node@26` began rejecting at compile time; the verifier now typechecks clean under both `^24` (what it ships on) and `26`.

- [#26](https://github.com/wholeearthlabs/realreel-c2pa/pull/26) [`2bb4d97`](https://github.com/wholeearthlabs/realreel-c2pa/commit/2bb4d97005944bda7ca5c1dbd18eec7f011a12c8) Thanks [@boojamya](https://github.com/boojamya)! - Raise the supported Node floor to 24, matching the runtime the image has shipped since it moved to `node:24-bookworm-slim`.

  `engines` said `>=22` and CI tested on 22 while the container ran 24, so the suite gating verification never exercised the runtime executing it — and 22 entered maintenance-only in October 2025. Node 24 is Active LTS through 2026-10-20 and supported to 2028-04-30. `@types/node` moves to `^24` to match.

- Updated dependencies [[`a6f8caa`](https://github.com/wholeearthlabs/realreel-c2pa/commit/a6f8caa2f34c925425f5f19af49c8dc775548617), [`ac8ac9b`](https://github.com/wholeearthlabs/realreel-c2pa/commit/ac8ac9bb98bec927d03994924f88a5d17d852868)]:
  - @realreel/c2pa-trust-core@0.4.1

## 0.7.0

### Minor Changes

- [`416e1a8`](https://github.com/wholeearthlabs/realreel-c2pa/commit/416e1a89e17b7b6ab87fbb529e62aae4081eabf0) Thanks [@boojamya](https://github.com/boojamya)! - Dual trust anchors (v2 `realreel` + `realreel-legacy`) and ledger-backed leaf
  validity. checkLedgerTimeBounds replaces the flat 180-day cert-lifetime ceiling
  with per-leaf issued_at/expires_at from lookup_signing_key_revocation — apply the
  app-side RPC reshape before deploying this image. Adds the ocsp-leaf leaf-status
  OCSP responder.

## 0.6.2

### Patch Changes

- [`d6baeff`](https://github.com/wholeearthlabs/realreel-c2pa/commit/d6baeff49a287e0e20309f5ec6c762936374199e) Thanks [@boojamya](https://github.com/boojamya)! - Fix two EXIF metadata-derivation bugs in the photo verifier:
  - **UserComment is no longer dropped.** Spec-compliant EXIF `UserComment` tags store their text after an 8-byte character-code prefix (`ASCII\0\0\0`, `UNICODE\0`, `JIS\0\0\0\0\0`, or 8 NULs). exifr returns the value with that prefix intact, and its NUL bytes tripped the control-byte guard, so the comment was silently discarded from derived metadata. The prefix is now stripped before formatting, so capture breadcrumbs (and any camera UserComment) display again.
  - **GPS coordinates no longer leak into display entries.** exifr emits `latitude`/`longitude`/`altitude` convenience keys even with `gps: false`, and the coordinate-scrub regex didn't match those labels — so precise coordinates could reach `media.metadata` for any GPS-bearing upload. Those keys are now scrubbed; coordinates remain authoritative only from the signed assertion.
  - **Hardening.** Every derived value is clamped to a max length (no oversized comment can bloat `media.metadata`), the video `creation_time` fallback now routes through the same value guard, and exifr's `sanitize` option is pinned explicitly.

## 0.6.1

### Patch Changes

- [`53a1d8a`](https://github.com/wholeearthlabs/realreel-c2pa/commit/53a1d8afcd9a3c84c752e20724ed082c9aea4432) Thanks [@boojamya](https://github.com/boojamya)! - Make the `/verify` asset fetch/buffer ceiling configurable. The size gate
  previously hard-coded a 50 MiB limit (`MAX_ASSET_BYTES`); it now reads
  `config.maxAssetBytes`, overridable via the optional `MAX_ASSET_MIB` env var
  and defaulting to 50 (so default behavior is unchanged). Set it to match the
  asset-storage bucket's `file_size_limit` when that exceeds 50 MiB — otherwise
  an upload whose size lands in the gap band passes Storage and then fails
  verification as oversize. Validated at startup: non-positive or above a 512 MiB
  sanity ceiling throws.

- [`a7bb35d`](https://github.com/wholeearthlabs/realreel-c2pa/commit/a7bb35d606965ec75f88afd27f3aaf6c896586a4) Thanks [@boojamya](https://github.com/boojamya)! - Add a per-upload content hash so a consumer can block re-posting the same
  capture to one profile. The verifier now derives `contentHash` and returns it
  in the `/verify` 200 response: `sha256("rrc1:" + identity)`, where `identity`
  is the resolved Stage-1 capture manifest label (walked past any interposed TSA
  Update Manifests) plus, for video, the signed `c2pa.trimmed`/`c2pa.cropped`
  parameters (canonicalized). Anchored to the capture, not the bytes — so the same
  capture re-uploaded with any transform collides, while two different video trims
  do not. The verifier is stateless about dedup; enforcing uniqueness (e.g. a
  `UNIQUE(user_id, content_hash)` index) is the consumer's job.

  trust-core gains `buildContentIdentity` and `extractContentExtent` (new
  `policies/content-hash`), a shared `extractActionEntries` walk now backing
  `extractManifestActions`, and a `DUPLICATE_CONTENT` error code for consumers
  that map a uniqueness violation to a user-facing reject.

- Updated dependencies [[`a7bb35d`](https://github.com/wholeearthlabs/realreel-c2pa/commit/a7bb35d606965ec75f88afd27f3aaf6c896586a4)]:
  - @realreel/c2pa-trust-core@0.3.0

## 0.6.0

### Minor Changes

- [`fba91ab`](https://github.com/wholeearthlabs/realreel-c2pa/commit/fba91abc08666c5063b1e86469fa471db899aa90) Thanks [@boojamya](https://github.com/boojamya)! - Location-privacy gate: enforce the uploader's declared location level. The
  `/verify` request now carries a required `declaredLocation` field (`none` |
  `general` | `precise`, forwarded unsigned). A non-precise level rejects any GPS
  present in either the validated file bytes or the signed assertion with
  `LOCATION_PRIVACY_VIOLATION`. This is additive to the existing bytes-vs-assertion
  spine (kept as the arg-independent backstop) and closes its two blind spots when
  the level is known: a correlated double-regression, and the Direction-2
  assertion-only leak the spine could previously only signal. Strict — a request
  missing or carrying an invalid level is a 400.

### Patch Changes

- [`7e8806d`](https://github.com/wholeearthlabs/realreel-c2pa/commit/7e8806da4195fb24b11e7dbf0acf5e25bf9227d4) Thanks [@boojamya](https://github.com/boojamya)! - Move the declared location level into trust-core as the single source of truth:
  add `LocationLevel`, `LOCATION_LEVELS`, and the `isLocationLevel` guard. The
  verifier's location-privacy gate and POST /verify validation now consume them
  instead of a local copy, so the client and verifier can't drift on the level set.
- Updated dependencies [[`7e8806d`](https://github.com/wholeearthlabs/realreel-c2pa/commit/7e8806da4195fb24b11e7dbf0acf5e25bf9227d4)]:
  - @realreel/c2pa-trust-core@0.2.0

## 0.5.0

### Minor Changes

- [`5c25737`](https://github.com/wholeearthlabs/realreel-c2pa/commit/5c257376b314bd2fdecc94be464cdfeb8e1562a1) Thanks [@boojamya](https://github.com/boojamya)! - Add a server-side location-privacy backstop.

  The verifier now cross-checks GPS presence in the validated file bytes against
  the signed manifest and rejects an upload (with `LOCATION_PRIVACY_VIOLATION`)
  whose bytes carry coordinates the manifest doesn't — closing the gap where a
  client-side GPS strip on a non-precise ("none"/"general") upload could silently
  publish exact coordinates if it ever regressed. The reverse mismatch (manifest
  carries coordinates the bytes don't) is reported to telemetry rather than
  rejected.

### Patch Changes

- Updated dependencies [[`5c25737`](https://github.com/wholeearthlabs/realreel-c2pa/commit/5c257376b314bd2fdecc94be464cdfeb8e1562a1)]:
  - @realreel/c2pa-trust-core@0.1.2

## 0.4.0

### Minor Changes

- [`1189ec9`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1189ec9a8c8bba144e63bae03fa132d7e57469ab) Thanks [@boojamya](https://github.com/boojamya)! - Derive displayed photo/video metadata from the verified upload.

  The `/verify` response now carries a `derived` object (`entries`, `latitude`, `longitude`, `location`, `metadataType`) so the metadata a viewer sees is bound to the verified upload instead of a client-supplied request field. Photos are byte-probed with `exifr`, video with `ffprobe` (the moov-box technical fields aren't in the manifest); GPS comes only from the signed `stds.exif`/`stds.iptc` assertion and is scrubbed from the byte probe, and the location string from the signed `org.realreel.upload` `locationLabel`. `ffprobe` is a new hard runtime dependency, baked into the image as a single sha256-pinned static binary.

## 0.3.0

### Minor Changes

- [`db809bb`](https://github.com/wholeearthlabs/realreel-c2pa/commit/db809bb97cdcdc3787cad2133001818c2d417e91) Thanks [@boojamya](https://github.com/boojamya)! - Lift the RFC-3161 Time-Stamping Authority provider name onto the sanitized
  manifest's `signature_info.timestamp_authority` (per manifest), parsed from
  c2pa-rs's `validation_results`, so a viewer can show "Timestamped by …" without
  re-reading the asset.
