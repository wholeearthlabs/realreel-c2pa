# realreel-ca-issuer

Issues device certificates, as a Cloud Run service. It runs
[`register-signing-key`](../register-signing-key/index.ts)'s handler unchanged:
platform attestation, CSR checks, leaf construction, and the signature from the
Claim Signing CA key in Cloud KMS. Only this service's identity can sign, and there
is no key file.

Settings and deploying are in [`DEPLOY.md`](./DEPLOY.md).

## How requests reach it

Apps call `register-signing-key` on the application backend, which relays the
request here with a shared secret (`x-realreel-relay-secret`). The relay has no
signing power: this service repeats every check itself, including the JWT, the AAL2
gate, the rate limit and the single-use challenge.

The [web-signer](../../web-signer) has no device to attest, so it calls a route of
its own, [`web_leaf.ts`](./web_leaf.ts), with a Google-signed ID token. That route
issues only for the one configured key: it returns the newest certificate, or a new
one once that is past two thirds of its life. To replace one early, set its
`superseded_at`; it stays valid. Revoking one retires the key, and nothing more is
issued until a new key is configured.

## Endpoints

| Route | Relay secret | Answer |
|---|---|---|
| `GET /health` | no | `200 ok` |
| `GET /health/kms` | yes | `200 ready` once KMS is reachable and its key matches the intermediate, else `503`. Signs nothing. |
| `POST /web-leaf` | no, ID token for the audience `realreel-ca-issuer` | `{ leafChainPEM }` for a body of `{ csrPem }`. Only when configured. |
| anything else | yes | `register-signing-key`, same responses as the edge function |

## Local dev

There's no metadata server locally, so set `GCP_KMS_SA_JSON` (a key for a
development CA) and `REALREEL_INTERMEDIATE_CERT_PEM`, then:

```sh
cd ca && deno run --allow-net --allow-env --allow-read issuer/main.ts
```

[`issue-dev-web-leaf.ts`](../scripts/issue-dev-web-leaf.ts) gets the web-signer's
certificate from that development CA, with the same handler.
