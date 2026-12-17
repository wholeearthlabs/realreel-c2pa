# Contributing

Thanks for your interest in RealReel's open C2PA stack. This repository contains
the cryptographic **signing** and **verification** code behind RealReel,
published for transparency and community review. The RealReel application itself
remains closed-source; this is the part we want anyone to be able to inspect,
learn from, and build trust in.

## Ground rules

- This is **security-sensitive** code. Favor clarity, small focused changes, and
  tests over cleverness.
- By contributing, you agree that your contributions are licensed under the
  project's **Apache License 2.0** (see `LICENSE`).
- **Do not** report security vulnerabilities in public issues — see
  [`SECURITY.md`](./SECURITY.md).

## Repository layout

See [What's inside](./README.md#whats-inside) for what each workspace is, and
[Quickstart](./README.md#quickstart) for the build and test commands.

## Pull requests

- Keep PRs focused and describe the change **and its security rationale**.
- Keep the existing suites green. Add a test when the change needs one (a
  security invariant, a bug that could come back, non-obvious logic), not for
  trivial wiring.
- Note any change that affects the trust model, the wire format, or a public
  interface.
- If your change affects a **workspace package** (`@realreel/c2pa-trust-core`,
  `@realreel/photo-attest`, or the private `@realreel/verifier`,
  `@realreel/web-signer` or `@realreel/transcoder`), include a changeset: run
  `npx changeset`, pick the package(s) and bump, and commit the generated
  `.changeset/*.md`. This drives each package's version + changelog; the
  private packages' are maintained but never published (the verifier ships as a
  container — see [`RELEASING.md`](RELEASING.md)). The Deno services (`ca/`,
  `ocsp/`, `ocsp-leaf/`, `pki/`) aren't workspaces and need none, and neither
  does a devDependency-only change, unless it alters what ships
  (e.g. a compiler bump that changes emitted output). Runtime dependency bumps
  do need one.
  