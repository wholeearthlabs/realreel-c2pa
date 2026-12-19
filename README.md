# RealReel C2PA

[![CI](https://img.shields.io/github/actions/workflow/status/wholeearthlabs/realreel-c2pa/ci.yml?branch=main&label=CI)](https://github.com/wholeearthlabs/realreel-c2pa/actions/workflows/ci.yml)
[![c2pa-trust-core on npm](https://img.shields.io/npm/v/@realreel/c2pa-trust-core?label=c2pa-trust-core)](https://www.npmjs.com/package/@realreel/c2pa-trust-core)
[![photo-attest on npm](https://img.shields.io/npm/v/@realreel/photo-attest?label=photo-attest)](https://www.npmjs.com/package/@realreel/photo-attest)
[![verifier image](https://img.shields.io/github/package-json/v/wholeearthlabs/realreel-c2pa?filename=verifier%2Fpackage.json&label=verifier)](https://github.com/wholeearthlabs/realreel-c2pa/pkgs/container/realreel-verifier)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)

**Open-source C2PA signing and verification behind [RealReel](https://realreel.xyz).**

RealReel is a photo-sharing app that accepts only unedited photos with verifiable
[C2PA](https://c2pa.org/) capture provenance. The app is closed source. This repo
is the part anyone can read, audit and reuse: how a capture is signed on the
device and verified on the server.

## How it works

```mermaid
flowchart LR
  subgraph device["Device · native/"]
    key["Hardware key<br/>Secure Enclave · StrongBox / TEE"] --> s1["Stage 1<br/>capture"] --> s2["Stage 2<br/>upload"]
  end
  ca["ca/<br/>enrollment CA"]
  verifier["verifier/<br/>chain · revocation<br/>actions · attestation"]
  ok(["accepted"])

  key <-->|attest ⇄ leaf cert| ca
  s2 --> verifier --> ok
```

Every RealReel photo carries a **two-stage C2PA manifest**, signed by a per-user
key that never leaves the device's secure hardware.

1. **Enroll** (once per device). Platform attestation (App Attest / Android Key
   Attestation) proves the key is hardware-bound, and the RealReel CA issues a
   short-lived leaf certificate.
2. **Capture (Stage 1).** The in-app camera signs the frame with that key.
3. **Upload (Stage 2).** The app signs a manifest that wraps Stage 1 as its
   `parentOf` ingredient, declares the upload transforms (resize, rotate,
   transcode) and carries a fresh platform attestation.
4. **Verify.** The verifier chain-validates both stages, checks revocation,
   enforces the action allowlist and checks the Stage 2 attestation before
   accepting the upload.

Trust is keyed by **root certificate**, so a capture from another camera whose
root is on the trust list can serve as Stage 1.
[`TRUST_ARCHITECTURE.md`](./TRUST_ARCHITECTURE.md) covers the full model and its
limits, and how to
[verify a RealReel photo yourself](./TRUST_ARCHITECTURE.md#verify-a-realreel-photo-yourself)
with `c2patool`.

## What's inside

| Path                          | What it is                                                                                     | Ships as                                                                                     |
| ----------------------------- | ---------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| [`trust-core/`](./trust-core) | Trust list, action policies, and C2PA manifest shapes — pure TypeScript, shared by app + verifier. | npm · [`@realreel/c2pa-trust-core`](https://www.npmjs.com/package/@realreel/c2pa-trust-core) |
| [`native/`](./native)         | Hardware-backed capture signing: an Expo module (Swift / Kotlin) with a TypeScript bridge.      | npm · [`@realreel/photo-attest`](https://www.npmjs.com/package/@realreel/photo-attest)       |
| [`verifier/`](./verifier)     | C2PA verification service: chain validation, revocation, attestation, TSA checks.               | Container (Node) · Cloud Run                                                                 |
| [`web-signer/`](./web-signer) | Signs uploads made from the RealReel website, with the app's checks and edits.                  | Node service · not deployed yet                                                              |
| [`transcoder/`](./transcoder) | Trims, turns and encodes the web-signer's videos, and draws the watermark on shared copies, away from the signing key. | Node service · not deployed yet                                                              |
| [`ca/`](./ca)                 | Enrollment CA: the certificate issuer, plus the attestation-challenge and revocation functions. | Container (Deno) · Cloud Run; Supabase Edge Functions (Deno)                                 |
| [`pki/`](./pki)               | Publishes the CA root and intermediate at `pki.realreel.xyz`.                                   | Cloudflare Worker                                                                            |
| [`ocsp/`](./ocsp)             | RFC 6960 OCSP at `ocsp.realreel.xyz`, the single AIA host.                                      | Cloudflare Worker                                                                            |
| [`ocsp-leaf/`](./ocsp-leaf)   | Leaf-certificate status behind that host, signed per request from the certificate ledger.      | Container (Deno) · Cloud Run                                                                 |
| [`examples/`](./examples)     | A runnable, end-to-end verify demo.                                                             | —                                                                                            |

An integrating app typically installs **both** npm packages: photo-attest
produces captures, trust-core describes and gates them.

## Quickstart

**Prerequisites:** [Node.js](https://nodejs.org) ≥ 24, [Deno](https://deno.com) ≥ 2,
and [Git LFS](https://git-lfs.com). The verifier's binary test fixtures live in
LFS, so install it **before** cloning (or run `git lfs pull` after).

```bash
git clone https://github.com/wholeearthlabs/realreel-c2pa.git && cd realreel-c2pa
npm install     # installs + links the npm workspaces
npm test        # every suite: trust-core, verifier, web-signer, ca, pki, ocsp, ocsp-leaf, native bridge
npm run demo    # verify a real RealReel photo end-to-end — no services needed
```

Per workspace:

```bash
npm run test:trust-core     # vitest
npm run test:verifier       # vitest (tsc: npm run typecheck:verifier)
npm run test:web-signer     # tsc, then vitest
npm run test:native         # vitest — the native TS bridge
npm run test:ca             # deno test — likewise test:pki, test:ocsp, test:ocsp-leaf
npm run lint                # deno lint + fmt, then eslint, across every workspace
```

The Swift and Kotlin sources build only inside an Expo app, so here only the
TypeScript bridge builds and runs tests.

## Docs

| Doc                                              | Covers                                                               |
| ------------------------------------------------ | -------------------------------------------------------------------- |
| [`TRUST_ARCHITECTURE.md`](./TRUST_ARCHITECTURE.md) | The trust model end to end: the claim, its defenses, and its limits. |
| [`ADAPTING.md`](./ADAPTING.md)                   | Reusing this stack in your own app — what's RealReel-specific and the swap points. |
| [`CONTRIBUTING.md`](./CONTRIBUTING.md)           | Development workflow and contribution guidelines.                    |
| [`RELEASING.md`](./RELEASING.md)                 | The release flow for every package and service.                      |
| [`SECURITY.md`](./SECURITY.md)                   | Reporting a vulnerability — privately.                               |

## License

[Apache-2.0](./LICENSE) © Whole Earth Labs LLC. Third-party attributions are in
[`NOTICE`](./NOTICE).
