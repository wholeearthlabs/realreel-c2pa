# Deploying and operating the OCSP Worker

## Deploy (one-time)

Needs the `realreel.xyz` zone on this Cloudflare account and wrangler auth
(`npx wrangler login`). The free plan is enough.

```bash
cd ocsp
deno install                                   # materializes node_modules for bundling
npx wrangler kv namespace create OCSP_RESPONSES
#   → paste the returned id into wrangler.toml kv_namespaces
npx wrangler deploy
```

`custom_domain = true` provisions DNS + edge TLS for `ocsp.realreel.xyz` on the
first deploy.

**Run `deno install` before every redeploy.** wrangler bundles from
`node_modules`, not the import map, so after a pin change a stale checkout ships
the old package with no error.

Requests about leaf certificates are relayed to the
[`ocsp-leaf`](../ocsp-leaf/DEPLOY.md) URL in `LEAF_RESPONDER_ORIGIN`
(`wrangler.toml`); without it they answer `unauthorized`. The relay also needs the
secret that service checks. If it is missing or stale, they answer `internalError`:

```bash
npx wrangler secret put LEAF_RELAY_SECRET
```

### Cloudflare zone settings (load-bearing)

- **Always Use HTTPS must be OFF for this host.** OCSP clients (openssl, c2pa-rs)
  don't follow redirects, so a 301 to https breaks them outright — stricter than
  `pki/`, whose AIA fetchers do follow. Disable it with a Configuration Rule for
  `ocsp.realreel.xyz`, or keep the zone-level toggle off.
- **Bot Fight Mode / Browser Integrity Check / a raised Security Level** must not
  challenge this host: OCSP clients send unusual or empty User-Agents and would
  get an HTML challenge where DER belongs. Exempt the host as for `pki/`, then
  prove it with the `curl -A ''` check under [Verify](#verify).

## Refresh job setup (one-time)

GitHub Actions authenticates to GCP via **Workload Identity Federation** — no
long-lived GCP credential exists anywhere. In the CA's GCP project:

```bash
PROJECT_ID=<the CA GCP project>
PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')
REPO=wholeearthlabs/realreel-c2pa

gcloud services enable iamcredentials.googleapis.com sts.googleapis.com \
  --project="$PROJECT_ID"

# Dedicated service account for the refresh job.
gcloud iam service-accounts create ocsp-refresh \
  --project="$PROJECT_ID" --display-name="OCSP response refresh (GitHub Actions)"

# The standing signer grant, scoped to the RESPONDER key only. (The root key
# deliberately has no standing signer; this key exists to sign on a schedule.)
gcloud kms keys add-iam-policy-binding realreel-ocsp-root \
  --project="$PROJECT_ID" --keyring=realreel-ca-v2 --location=us \
  --member="serviceAccount:ocsp-refresh@$PROJECT_ID.iam.gserviceaccount.com" \
  --role=roles/cloudkms.signer

# GitHub OIDC federation, locked to this repository.
gcloud iam workload-identity-pools create github-actions \
  --project="$PROJECT_ID" --location=global --display-name="GitHub Actions"

gcloud iam workload-identity-pools providers create-oidc github \
  --project="$PROJECT_ID" --location=global \
  --workload-identity-pool=github-actions \
  --issuer-uri="https://token.actions.githubusercontent.com" \
  --attribute-mapping="google.subject=assertion.sub,attribute.repository=assertion.repository" \
  --attribute-condition="assertion.repository == '$REPO'"

gcloud iam service-accounts add-iam-policy-binding \
  "ocsp-refresh@$PROJECT_ID.iam.gserviceaccount.com" \
  --project="$PROJECT_ID" --role=roles/iam.workloadIdentityUser \
  --member="principalSet://iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/github-actions/attribute.repository/$REPO"
```

Then set these under Settings → Secrets and variables → Actions:

| Kind     | Name                               | Value                                                                                             |
| -------- | ---------------------------------- | ------------------------------------------------------------------------------------------------- |
| variable | `GCP_WORKLOAD_IDENTITY_PROVIDER`   | `projects/<PROJECT_NUMBER>/locations/global/workloadIdentityPools/github-actions/providers/github` |
| variable | `GCP_OCSP_REFRESH_SERVICE_ACCOUNT` | `ocsp-refresh@<PROJECT_ID>.iam.gserviceaccount.com`                                               |
| variable | `CLOUDFLARE_ACCOUNT_ID`            | the Cloudflare account id                                                                         |
| secret   | `CLOUDFLARE_API_TOKEN`             | token with **Account → Workers KV Storage: Edit**                                                 |

### Manual / first refresh (local)

Any identity holding `cloudkms.signer` on the responder key can run the job — e.g.
a temporary user grant (owner does **not** imply KMS signing):

```bash
gcloud kms keys add-iam-policy-binding realreel-ocsp-root \
  --project="$PROJECT_ID" --keyring=realreel-ca-v2 --location=us \
  --member="user:$(gcloud config get-value account)" --role=roles/cloudkms.signer

cd ocsp
deno run --allow-read --allow-write --allow-env --allow-run=gcloud \
  build-ocsp-responses.ts --out-dir out

# Independent openssl check BEFORE publishing (the workflow runs the same;
# repeat with -sha256 and response-sha256.der):
openssl ocsp -issuer ../verifier/trust-sources/realreel/realreel-c2pa-root.pem \
  -cert ../verifier/trust-sources/realreel/realreel-claim-signing-ca.pem \
  -respin out/response-sha1.der -no_nonce \
  -CAfile ../verifier/trust-sources/realreel/realreel-c2pa-root.pem
# → Response verify OK; status matches what you built

npx wrangler kv key put response:sha1   --path out/response-sha1.der   --binding OCSP_RESPONSES --remote
npx wrangler kv key put response:sha256 --path out/response-sha256.der --binding OCSP_RESPONSES --remote

gcloud kms keys remove-iam-policy-binding realreel-ocsp-root \
  --project="$PROJECT_ID" --keyring=realreel-ca-v2 --location=us \
  --member="user:$(gcloud config get-value account)" --role=roles/cloudkms.signer
```

## Verify

```bash
CERTS=verifier/trust-sources/realreel
openssl ocsp -issuer "$CERTS/realreel-c2pa-root.pem" \
  -cert "$CERTS/realreel-claim-signing-ca.pem" \
  -url http://ocsp.realreel.xyz -resp_text -no_nonce \
  -CAfile "$CERTS/realreel-c2pa-root.pem"
# → Response verify OK ; realreel-claim-signing-ca.pem: good
#   signed by CN=RealReel OCSP Responder 1 (P-384, root-delegated)

# The bot-exemption proof: an empty User-Agent must still get DER, not a challenge.
curl -s -A '' "http://ocsp.realreel.xyz/$(openssl ocsp \
  -issuer "$CERTS/realreel-c2pa-root.pem" -cert "$CERTS/realreel-claim-signing-ca.pem" \
  -no_nonce -reqout /dev/stdout | base64)" | openssl ocsp -respin /dev/stdin -resp_text -noverify | head -5
```

After every publish, the refresh workflow re-proves the live endpoint
(`verify-live` in `refresh-ops.ts`: POST and GET must both serve bytes identical
to the just-published response) and opens a tracking issue (label `ocsp`) on any
failure. `refresh-ops.ts` also carries the workflow's status resolve/persist
logic, so the YAML stays thin `deno run` steps.

## Rotation and revocation

- **Responder cert re-issue (annual, in a root mini-ceremony; app repo:
  `docs/runbooks/c2pa-ca-key-ceremony-design.md`):** the weekly trust-anchor audit
  warns 60 days before expiry. Replace
  `verifier/trust-sources/realreel/realreel-ocsp-responder-1.pem` with the newly
  ceremony-issued cert; the next refresh embeds and verifies against it. If the
  ceremony minted a new **key version**, also bump `KEY_VERSION_DEFAULT` in
  `build-ocsp-responses.ts`. Nothing in the Worker changes.
- **ICA compromise (revoke ≤ 72 h, CP §3.6):** dispatch *Refresh OCSP responses*
  with `status=revoked`, a `revocation_time`, and optionally
  `revocation_reason=1` (keyCompromise). The status is **sticky**: once the live
  check passes, the workflow persists it to the `ica-status` KV key, and every
  scheduled run re-signs it with a fresh validity window. Edge caches expire
  within an hour (`max-age=3600`). Only an explicit `status=good` dispatch
  restores `good` — neither a scheduled run nor the dispatch default (`inherit`)
  can flip it. `ica-status` is workflow-managed; touch it by hand only in
  recovery (`wrangler kv key put ica-status … --binding OCSP_RESPONSES --remote`).
- **ICA rotation (new ICA under the same root):** CertID targets come from
  `realreel-claim-signing-ca.pem` at runtime, so updating that PEM (the `pki/`
  rotation step) re-points this responder automatically; run a refresh so the
  pre-signed responses match the new serial.
