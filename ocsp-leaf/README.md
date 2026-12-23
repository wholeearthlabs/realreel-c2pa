# realreel-ocsp-leaf

Live RFC 6960 responder for **RealReel leaf certificates**, the per-device signing
certificates issued by the Claim Signing ICA. It signs each answer with Cloud KMS,
from the certificate ledger. The ICA's own status is pre-signed by the Worker in
[`ocsp/`](../ocsp).

Deploying, health checks and rotation are in [`DEPLOY.md`](./DEPLOY.md).

## How requests reach it

Certificates point at `http://ocsp.realreel.xyz`, the [`ocsp/`](../ocsp) Worker,
which relays requests about RealReel leaves here with a shared secret
(`x-realreel-relay-secret`). Without the secret this service answers `403`, so the
open internet can't spend a KMS signature per request.

## Answers

| Ledger                    | Answer                                      |
| ------------------------- | ------------------------------------------- |
| row, `revoked_at IS NULL` | **good** (signed)                           |
| row, `revoked_at` set     | **revoked** (signed)                        |
| no row                    | unsigned **unauthorized** (RFC 5019 §2.2.3) |

Every issued leaf has a ledger row before it leaves the CA, so a real one always
gets a signed answer. Superseded and expired leaves answer **good**: relying
parties judge expiry from the certificate itself. Answers are valid for 24 hours
by default (`OCSP_LEAF_VALIDITY_HOURS`, at most 72), which bounds how long a
revocation can go unseen.

| Route                               | Does                                       |
| ----------------------------------- | ------------------------------------------ |
| `POST /`                            | DER `OCSPRequest` body, one CertID, ≤ 8 KiB |
| `GET /{url-encoded base64 request}` | The same request in the path               |
| `GET /healthz`, `GET /healthz/ready` | Liveness, and a database round trip       |

## Local dev

```sh
cd ocsp-leaf
deno task test                 # pure-core tests (ephemeral signer)
DATABASE_URL=… GCP_KMS_KEY_RESOURCE=… GCP_KMS_SA_JSON=… LEAF_RELAY_SECRET=dev \
  deno task start
# openssl can't add headers, so curl the DER by hand:
openssl ocsp -issuer ../verifier/trust-sources/realreel/realreel-claim-signing-ca.pem \
  -serial 0x<hex> -reqout /tmp/req.der -no_nonce
curl -sS --data-binary @/tmp/req.der -o /tmp/resp.der \
  -H 'content-type: application/ocsp-request' \
  -H 'x-realreel-relay-secret: dev' http://localhost:8080/
openssl ocsp -respin /tmp/resp.der -resp_text -no_nonce \
  -issuer ../verifier/trust-sources/realreel/realreel-claim-signing-ca.pem \
  -VAfile ../verifier/trust-sources/realreel/realreel-leaf-ocsp-responder-1.pem
```
