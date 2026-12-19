# Releasing

Every npm workspace versions through Changesets; what differs is the release
output. Know which one you're cutting.

| Artifact | Dir | Type | Versioning | Release trigger | Output |
| --- | --- | --- | --- | --- | --- |
| `@realreel/c2pa-trust-core` | `trust-core/` | npm package | Changesets | merge the "Version Packages" PR | npm publish (OIDC provenance) |
| `@realreel/photo-attest` | `native/` | npm package | Changesets | merge the "Version Packages" PR | npm publish (OIDC provenance) |
| verifier | `verifier/` | container image | Changesets (private, no publish) | push `verifier-v<semver>` | GHCR image + SLSA provenance |
| web-signer | `web-signer/` | container image | Changesets (private, no publish) | push `web-signer-v<semver>` | GHCR image + SLSA provenance |
| transcoder | `transcoder/` | container image | Changesets (private, no publish) | push `transcoder-v<semver>` | GHCR image + SLSA provenance |
| ocsp-leaf | `ocsp-leaf/` | container image | manual (`deno.json` `version`) | push `ocsp-leaf-v<semver>` | GHCR image + SLSA provenance |
| ca-issuer | `ca/issuer/` | container image | the git tag only | push `ca-issuer-v<semver>` | GHCR image + SLSA provenance |
| ca | `ca/` | Deno functions | — (not a workspace) | deploy-from-source | no versioned release |

## npm packages (Changesets)

`@realreel/c2pa-trust-core` and `@realreel/photo-attest` are versioned with
[Changesets](https://github.com/changesets/changesets).

1. With your change, add a changeset and commit the generated file:

   ```bash
   npx changeset   # pick the package(s) + semver bump + changelog line
   ```

   Dependency bumps follow the same rule by what they move: a **runtime**
   dependency needs a changeset (one per batch, committed on the Dependabot branch
   before the squash-merge, is the convention); a **devDependency**-only bump needs
   none, since the verifier image installs with `--omit=dev` and the published
   build output doesn't change, unless the tool change alters what ships (the
   TypeScript 7 bump, which changed trust-core's emit config, carried one).

2. Merge to `main`. [`release.yml`](.github/workflows/release.yml) opens (or
   updates) a single "Version Packages" PR that applies the pending bumps and
   changelogs. Every later change that lands on `main` with its own changeset
   re-runs the workflow and **accumulates into the same PR** — so to batch a
   release, just keep merging and leave the PR open.
3. Merge the "Version Packages" PR when you're ready to ship. Only that merge
   publishes — the same workflow pushes every accumulated package to npm via
   Trusted Publishing (OIDC — no stored token, provenance automatic).

## Verifier image (Changesets + git tag)

The verifier is `private`, so Changesets versions it and maintains
`verifier/CHANGELOG.md` but never publishes it — and (per `privatePackages.tag`
in [`.changeset/config.json`](.changeset/config.json)) never auto-tags it.
Versioning is automatic; cutting the image is a deliberate manual tag.

1. With a verifier change, add a changeset (same `npx changeset`) and pick
   `@realreel/verifier`. Merging the "Version Packages" PR bumps
   `verifier/package.json` and writes `verifier/CHANGELOG.md`. Nothing is
   published; no tag is created.
2. When you want to ship an image, tag the bumped version and push:

   ```bash
   git tag verifier-v0.3.0          # match verifier/package.json
   git push origin verifier-v0.3.0
   ```

   The tag triggers
   [`publish-verifier-image.yml`](.github/workflows/publish-verifier-image.yml),
   which builds and pushes `ghcr.io/wholeearthlabs/realreel-verifier:0.3.0`
   (+ `latest`) with SLSA build provenance.

The tag stays manual on purpose: the default `GITHUB_TOKEN` can't trigger the
image workflow, so auto-tagging would need an extra CI credential — and keeping
it manual means a human decides when a production image is cut.

Tagging publishes the attested image; it does **not** deploy to production.
Cloud Run pulls from Artifact Registry — build, push, and deploy per
[`verifier/DEPLOY.md`](verifier/DEPLOY.md).

## web-signer and transcoder images (Changesets + git tag)

The same two steps as the verifier. The web-signer's image holds trust-core, the
verifier's checks and its trust sources, and Changesets doesn't bump it when they
change. Pick `@realreel/web-signer` too in such a changeset, and release it with the
verifier, or the two disagree on what to accept. Merge the "Version Packages" PR,
then tag the version it wrote:

```bash
git tag web-signer-v0.1.0        # match web-signer/package.json
git push origin web-signer-v0.1.0
```

That triggers
[`publish-web-signer-image.yml`](.github/workflows/publish-web-signer-image.yml)
→ `ghcr.io/wholeearthlabs/realreel-web-signer:0.1.0` with SLSA provenance, and
drafts a GitHub release. For the transcoder, tag `transcoder-v<semver>`. A tag
that doesn't match `package.json` fails. Deploy per
[`web-signer/DEPLOY.md`](web-signer/DEPLOY.md).

## ocsp-leaf image (git tag)

Deno, so outside Changesets. Bump `version` in `ocsp-leaf/deno.json`, then tag
the same semver:

```bash
git tag ocsp-leaf-v0.1.0
git push origin ocsp-leaf-v0.1.0
```

That triggers
[`publish-ocsp-leaf-image.yml`](.github/workflows/publish-ocsp-leaf-image.yml)
→ `ghcr.io/wholeearthlabs/realreel-ocsp-leaf:0.1.0` with SLSA provenance.
Deploy with `make deploy-ocsp-leaf TAG=ocsp-leaf-v0.1.0`.

## ca-issuer image (git tag)

The certificate issuer has no in-repo version; the tag is the release. It
bundles `ca/` code, so tag it after any change to the issuance path
(`deno info ca/issuer/main.ts` lists it):

```bash
git tag ca-issuer-v0.1.0
git push origin ca-issuer-v0.1.0
```

That triggers
[`publish-ca-issuer-image.yml`](.github/workflows/publish-ca-issuer-image.yml)
→ `ghcr.io/wholeearthlabs/realreel-ca-issuer:0.1.0` with SLSA provenance.
Deploy with `make deploy-ca-issuer TAG=ca-issuer-v0.1.0`.

## ca

`ca/` (Deno functions) isn't an npm workspace, so it's outside Changesets
entirely. No version, no changelog, no tag — it deploys from source.
