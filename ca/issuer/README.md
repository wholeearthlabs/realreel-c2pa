# realreel-ca-issuer

Device-certificate issuance as a Cloud Run service. It runs
[`register-signing-key`](../register-signing-key/index.ts)'s handler unchanged:
platform attestation, CSR checks, leaf construction, and the Cloud KMS signature
from the Claim Signing CA key. On Cloud Run the KMS token comes from the
metadata server for the service's own account, so there is no key file that can
sign, and only this service's identity can.

## How requests reach it

Apps call `register-signing-key` on the application backend. That function
checks the session JWT at the gateway and relays the request body and
`Authorization` header here, adding the shared `x-realreel-relay-secret` header
(see [`relay-auth.ts`](../../ocsp-leaf/relay-auth.ts)). The relay holds no
signing power: this service repeats every check itself, including the JWT, the
AAL2 gate, the rate limit, and the single-use challenge. The secret only keeps
the internet from reaching the handler directly.

The [web-signer](../../web-signer) has no device to attest, so its certificate
(`CN=RealReel Web`, assurance level 1) comes from a route of its own,
[`web_leaf.ts`](./web_leaf.ts). It calls the route directly with a Google-signed
ID token of its service account. The answer is always a certificate for the one
configured key: the newest one in the ledger, or a new one once that is past two
thirds of its life. To replace one early, set its `superseded_at`: it stays valid
and the next request gets a new one. Revoking one retires the key: nothing more is
issued for it, and `lookup_signing_key_revocation` should report all its
certificates as revoked. Configure a new key to resume.

## Endpoints

| Route | Relay secret | Answer |
|---|---|---|
| `GET /health` | no | `200 ok` (liveness; Cloud Run's frontend answers `/healthz` itself) |
| `GET /health/kms` | yes | `200 ready` once the runtime identity reaches KMS and the KMS key matches the intermediate; `503` otherwise. Signs nothing. |
| `POST /web-leaf` | no, ID token for the audience `realreel-ca-issuer` | `{ leafChainPEM }` for a body of `{ csrPem }`. Only when configured. |
| anything else | yes | `register-signing-key`, same responses as the edge function |

## Environment

The service refuses to start if a required value is missing or malformed, so a
misconfigured revision never takes traffic.

Required:

- `ISSUER_RELAY_SECRET` (secret): the relay's shared secret.
- `SUPABASE_URL`, `SUPABASE_ANON_KEY`.
- `SUPABASE_SECRET_KEYS` or `SUPABASE_SERVICE_ROLE_KEY` (secret).
- `GCP_KMS_KEY_RESOURCE`: the Claim Signing CA key version.
- `LEAF_CPL_RECORD_UUID_IOS`, `LEAF_CPL_RECORD_UUID_ANDROID`.
- `ANDROID_APP_SIGNING_CERT_SHA256`.

For the web-signer, all three or none:

- `WEB_SIGNER_SERVICE_ACCOUNT_ID`: its service account's numeric unique ID.
- `WEB_SIGNER_KEY_ID`: the base64 SHA-256 of its public key, as printed by
  `openssl pkey -pubin -in key.pub.pem -outform DER | openssl dgst -sha256 -binary | base64`.
- `LEAF_CPL_RECORD_UUID_WEB`.

Optional, with defaults in code: `ANDROID_MIN_APP_VERSION_CODE`,
`APPLE_TEAM_ID`, `APPLE_BUNDLE_ID`, `ANDROID_PACKAGE_NAME`, `LEAF_AIA_*`,
`LEAF_SUBJECT_*_V2`. When moving issuance from the edge function, carry over
any of these it sets.

`REALREEL_INTERMEDIATE_CERT_PEM` is optional here: the image bakes in
[`realreel-claim-signing-ca.pem`](../../verifier/trust-sources/realreel/realreel-claim-signing-ca.pem).
Never set `GCP_KMS_SA_JSON` on Cloud Run.

The database needs the RPCs the handler already calls, plus `check_rate_limit`
(see [`rate_limit.ts`](./rate_limit.ts)) and, for the web-signer,
`record_web_certificate` and read access to `issued_certificates`.

## Deploy (Cloud Run)

Images are built in CI, never locally. Tagging `ca-issuer-v<semver>` runs
[`publish-ca-issuer-image.yml`](../../.github/workflows/publish-ca-issuer-image.yml),
which pushes `ghcr.io/wholeearthlabs/realreel-ca-issuer:<semver>` with SLSA
build provenance. `make deploy-ca-issuer` deploys only an image whose
provenance shows that workflow, run for that tag:

```sh
git tag ca-issuer-v<semver> && git push origin ca-issuer-v<semver>
make deploy-ca-issuer TAG=ca-issuer-v<semver>   # config: ca/issuer/deploy.env
```

Deploys are image-only: env, secrets, the service account and scaling carry
over. The **first** deploy sets them, from the image copied to Artifact
Registry by digest as in [`ocsp-leaf`](../../ocsp-leaf/README.md#deploy-cloud-run):

```sh
gcloud run deploy realreel-ca-issuer \
  --image <region>-docker.pkg.dev/<ca-project>/<repo>/ca-issuer:<semver> \
  --region <region> --project <ca-project> \
  --service-account <issuer-sa> \
  --min-instances 0 --max-instances 3 --cpu 1 --memory 512Mi \
  --set-env-vars SUPABASE_URL=…,SUPABASE_ANON_KEY=…,GCP_KMS_KEY_RESOURCE=…,LEAF_CPL_RECORD_UUID_IOS=…,LEAF_CPL_RECORD_UUID_ANDROID=…,ANDROID_APP_SIGNING_CERT_SHA256=… \
  --set-secrets SUPABASE_SERVICE_ROLE_KEY=<service-key-secret>:latest,ISSUER_RELAY_SECRET=<relay-secret>:latest \
  --no-invoker-iam-check
```

The service account needs only its existing roles on the Claim Signing CA key
version (sign, view public key) and `roles/secretmanager.secretAccessor` on the
two secrets. `--no-invoker-iam-check` rather than `--allow-unauthenticated`, for
the reason the ocsp-leaf README gives.

## Local dev

There's no metadata server locally, so set `GCP_KMS_SA_JSON` (a key for a
development CA) and `REALREEL_INTERMEDIATE_CERT_PEM`, then:

```sh
cd ca && deno run --allow-net --allow-env --allow-read issuer/main.ts
```

[`issue-dev-web-leaf.ts`](../scripts/issue-dev-web-leaf.ts) gets the web-signer's
certificate from that development CA, with the same handler.
