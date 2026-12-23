# crJSON harness

`src/harness/` validates a file against the C2PA and TSA trust lists you give it, at
the instant you give it, and writes the result as
[crJSON](https://spec.c2pa.org/specifications/specifications/2.4/crJSON/crjson-format.html).
The verifier's tests use it to pin what the engine reports for each fixture.

## Running it

```bash
npm run crjson --workspace verifier -- \
  --asset input.jpg --trust-list C2PA-TRUST-LIST.pem --tsa-trust-list C2PA-TSA-TRUST-LIST.pem \
  --validation-time 2026-08-17T00:00:00Z --out input.crjson --record input.run.json
```

It needs `c2patool` and `libfaketime` (`brew install libfaketime` or
`apt-get install faketime`). The pinned image has both:

```bash
docker build -f verifier/Dockerfile --target crjson-harness -t crjson-harness .   # from the repo root
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" -w /work crjson-harness --asset input.jpg …
```

`--validation-time` needs an explicit offset (`Z` or `±hh:mm`). `--record` (else
stderr) receives the versions, input digests and whether the engine agreed.

| Exit | Meaning |
|---|---|
| 0 | crJSON written; the engine agreed with it |
| 2 | usage error or unreadable input |
| 3 | c2patool or faketime missing |
| 4 | the validator failed on the asset, so there is no crJSON |
| 5 | crJSON written, but the engine disagreed with it or failed on the asset (the record says which) |

## How it works

c2pa-node, the verifier's engine, can't write crJSON. So c2patool writes it, with the
settings `verify.ts` uses, and the engine validates the same file. The two results
are compared status by status, and a difference fails the run.

Both run with the clock frozen at the requested instant, and the output's keys are
sorted, so the same input always gives the same bytes.

crJSON covers only what c2pa-rs reports. RealReel's own policy (issuers, allowed
actions, attestation, revocation) has no place in it.

## Tests

`UPDATE_CRJSON_GOLDENS=1` regenerates the committed `.crjson` goldens; read the diff.
The suites skip locally when the tools are missing, and fail in CI
(`CRJSON_HARNESS_REQUIRED=1`).

## Version pins

c2patool and the engine must stay on the same c2pa-rs minor. The c2patool version and
checksum are pinned in `.github/workflows/ci.yml` and the Dockerfile's
`crjson-harness` stage:

| Component | Version | c2pa-rs |
|---|---|---|
| `@contentauth/c2pa-node` (the engine) | 0.12.4 | 0.92.4 |
| `c2patool` (writes the crJSON) | 0.29.1 | 0.92.8 |

An engine bump also runs the live OCSP suite
(`OCSP_NETWORK_TESTS=1 npx vitest run verify-ocsp-network`) and rechecks
`sdk/src/crypto/cose/ocsp.rs` at the new c2pa-rs tag: the parent revocation gate
counts a `notRevoked` only when the offline read didn't report it, which holds while
c2pa-rs judges a stapled response the same way with OCSP fetch off.

## Known crJSON deviations of c2patool 0.29.1

None of these touch the status codes:

- Each manifest carries `isUpdateManifest` and `isCompressedManifest`, which the 2.4
  schema doesn't allow (c2pa-rs #2185 adds them for the next one). The schema tests
  excuse exactly these two.
- Writing fails on an ingredient assertion that breaks the CDDL co-presence rule
  (spec §3.6.1 wants `{}` for that assertion).
- `validationResults` says `specVersion: "2.3.0"`, a constant in c2pa-rs. A test pins
  it, so a change is noticed.
