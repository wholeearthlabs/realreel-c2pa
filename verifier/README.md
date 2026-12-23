# RealReel C2PA Verifier

Cloud Run service that checks the C2PA manifest in every upload. The app's backend
calls it synchronously, before a post is created.

It accepts an upload only when:

- RealReel signed the active manifest, on an enrolled device or through the
  [web-signer](../web-signer). Another trusted camera's capture is accepted only
  wrapped inside one.
- The certificate chains and content hashes are valid, and no signing certificate or
  key is revoked.
- Every declared edit is on the allowlist, and nothing was made or changed by
  generative AI.
- The upload carries a fresh platform attestation or, from the website, a
  single-use challenge issued to the person posting.

[`TRUST_ARCHITECTURE.md`](../TRUST_ARCHITECTURE.md) explains the model behind these
checks. [`DEPLOY.md`](DEPLOY.md) and [`OPERATIONS.md`](OPERATIONS.md) cover running
the service.

## Trust list

The cameras the verifier accepts are declared in two files, joined by `id`:

- [`trusted-issuers.ts`](../trust-core/src/trust-list/trusted-issuers.ts) in
  trust-core says who each source is. The app reads the same list, so the two can't
  disagree on what counts as a trusted camera.
- [`trust-sources.yaml`](trust-sources.yaml) holds what only the verifier needs: the
  root certificate, the verification profile and the OCSP hosts.

Adding a camera takes no verifier code. The steps are at the top of
`trust-sources.yaml`.

## Development

```bash
make verifier-dev    # from the repo root; needs a local Postgres with the verifier schema
npm test             # from verifier/
docker build -f verifier/Dockerfile --target runtime -t realreel-verifier .   # from the repo root
```

Locally the verifier doesn't require attestation or make OCSP requests. Set
`NETWORK_REVOCATION=true` to test revocation of third-party captures.

The test fixtures are in [Git LFS](https://git-lfs.com). If the suite fails with
decode errors, run `git lfs pull`. The [crJSON tests](CRJSON_HARNESS.md) skip without
`c2patool` and `faketime`.

To use a database other than Postgres, pass your own `datastore` to `verify()`; the
interface is in [`src/ports.ts`](src/ports.ts).
