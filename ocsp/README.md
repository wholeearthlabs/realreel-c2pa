# realreel-ocsp

Cloudflare Worker answering **RFC 6960 OCSP** for the RealReel C2PA CA at
`http://ocsp.realreel.xyz`, the OCSP URL in the intermediate and leaf certificates.

Deploying, the refresh job's setup, rotation and revocation are in
[`DEPLOY.md`](./DEPLOY.md).

## How it works

The Worker answers for one certificate itself, the Claim Signing ICA. That status
almost never changes, so nothing signs at request time:

1. A [daily job](../.github/workflows/refresh-ocsp.yml) signs responses with Cloud
   KMS, checks them with openssl and publishes them to Workers KV. Each is valid
   for 7 days, so a few missed runs do no harm.
2. The Worker matches each request's CertID and returns the stored response.

| Request                                   | Answer                                              |
| ----------------------------------------- | --------------------------------------------------- |
| Names the ICA (SHA-1 or SHA-256 CertID)   | the pre-signed response                             |
| Names a certificate the ICA issued        | relayed to [`ocsp-leaf`](../ocsp-leaf), which signs live |
| Any other CertID, or several at once      | `unauthorized`, never `good` for an unknown serial  |
| Unparseable                               | `malformedRequest`                                  |
| No response in KV, or the relay failed    | `internalError`                                     |

Request nonces are ignored, because a pre-signed response can't echo one.

The Worker imports its certificates from `../verifier/trust-sources/realreel/`, so
it can't drift from the verifier's trust anchors.

## Tests

```bash
npm run test:ocsp   # from the repo root
```
