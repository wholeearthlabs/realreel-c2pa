# Deploying and operating ocsp-leaf

## Deploy (Cloud Run)

Images are built in CI, never locally: this service signs with the hierarchy's
delegated OCSP key, so the deployed bytes must trace to a commit. Tagging
`ocsp-leaf-v<semver>` (matching `deno.json`'s `version`) runs
[`publish-ocsp-leaf-image.yml`](../.github/workflows/publish-ocsp-leaf-image.yml),
which pushes `ghcr.io/wholeearthlabs/realreel-ocsp-leaf:<semver>` with SLSA
build provenance.

```sh
git tag ocsp-leaf-v<semver> && git push origin ocsp-leaf-v<semver>
make deploy-ocsp-leaf TAG=ocsp-leaf-v<semver>   # config: ocsp-leaf/deploy.env
```

`make deploy-ocsp-leaf` verifies that provenance, copies GHCR → Artifact
Registry by digest, and deploys **image-only**: env, secrets, the service
account, and the invoker-check setting all carry over. Anyone can check the same
image (make the GHCR package public first — new packages start private):

```sh
gh attestation verify oci://ghcr.io/wholeearthlabs/realreel-ocsp-leaf:<semver> \
  --repo wholeearthlabs/realreel-c2pa
```

The **first** deploy can't use `make deploy-ocsp-leaf`: an image-only deploy
would create the service without `DATABASE_URL` / `DATABASE_CA_CERT` /
`GCP_KMS_KEY_RESOURCE`, and
`main.ts` refuses to start without them. Copy the attested image by digest
yourself, then deploy it with the configuration later image-only deploys
preserve:

```sh
digest=$(docker buildx imagetools inspect \
  ghcr.io/wholeearthlabs/realreel-ocsp-leaf:<semver> --format '{{.Manifest.Digest}}')
docker buildx imagetools create \
  --tag <region>-docker.pkg.dev/<ca-project>/<repo>/ocsp-leaf:<semver> \
  "ghcr.io/wholeearthlabs/realreel-ocsp-leaf@${digest}"

gcloud run deploy realreel-ocsp-leaf \
  --image <region>-docker.pkg.dev/<ca-project>/<repo>/ocsp-leaf:<semver> \
  --region <region> --project <ca-project> \
  --service-account <ocsp-leaf-sa> \
  --set-env-vars GCP_KMS_KEY_RESOURCE=<leaf-ocsp-signing-key-version-resource> \
  --set-secrets DATABASE_URL=<readonly-url-secret>:latest,DATABASE_CA_CERT=<database-ca-secret>:latest,LEAF_RELAY_SECRET=<relay-secret>:latest \
  --startup-probe=httpGet.path=/healthz/ready,httpGet.port=8080,failureThreshold=6,periodSeconds=5,timeoutSeconds=4 \
  --no-invoker-iam-check
```

Not `--allow-unauthenticated`: that grants `roles/run.invoker` to `allUsers`,
which a domain-restricted-sharing constraint rejects. Disabling the invoker
check makes the service public without any binding, and it persists across
image-only deploys.

Then point the Worker at the service: set `LEAF_RESPONDER_ORIGIN` in
[`ocsp/wrangler.toml`](../ocsp/wrangler.toml) to its URL and
[redeploy the Worker](../ocsp/DEPLOY.md#deploy-one-time).

The service account needs:

- `roles/cloudkms.signer` on the leaf-OCSP signing key **only**.
- A read-only `DATABASE_URL` whose Postgres role has EXECUTE on
  `lookup_signing_key_revocation` (the role the verifier uses).
- `DATABASE_CA_CERT`: the database server's CA (the verifier's
  `verifier-database-ca`). The ledger connection runs TLS verify-full, and a
  remote database without it fails startup. A secret in another project is
  named `projects/<project-number>/secrets/<name>`.
- `roles/secretmanager.secretAccessor` on all three secrets above.

**Rotating the relay secret** has no zero-downtime path, so order it to fail
safe: add the new Secret Manager version, deploy the Worker's new secret first,
then point this service at it. In between, leaf status answers `internalError`
— retriable, never a wrong status.

**Auth:** on Cloud Run the KMS call uses the ambient service-account identity.
Locally, set `GCP_KMS_SA_JSON` and it signs exactly as the CA edge functions do.

## Health checks

Point external uptime checks at `/healthz/ready`: Cloud Run's frontend answers
exactly `/healthz` itself with a 404. Container-side probes are unaffected.

The two probes are the only paths that don't need the relay secret, because gating
them would put it in the revision spec, readable by any `run.viewer`. They reveal
only liveness and database reachability, but an anonymous flood of `/healthz/ready`
can still use up the small connection pool. To close that, point the startup probe
at `/healthz` and gate `/healthz/ready` with the rest.

## Query production

Against production, go through the real AIA URL. The Worker holds the secret, so
no header is needed — only direct-to-Cloud Run calls need it:

```sh
openssl ocsp -issuer ../verifier/trust-sources/realreel/realreel-claim-signing-ca.pem \
  -serial 0x<hex> -url http://ocsp.realreel.xyz -resp_text -no_nonce \
  -VAfile ../verifier/trust-sources/realreel/realreel-leaf-ocsp-responder-1.pem
```

## Revocation and rotation

- **Revocation:** revoke on `user_signing_keys` per the app repo's
  `docs/runbooks/revoke-signing-key.md`. The ledger trigger mirrors it, and this
  responder reflects it within the cache window — nothing to do here.
- **Responder cert re-issue** (annual — the weekly trust-anchor audit WARNs 60
  days out): mint via `ca/tools/build-ca-certs.ts ocsp-leaf`, commit the PEM,
  and redeploy (the PEM is baked into the image). A new key version also needs
  `GCP_KMS_KEY_RESOURCE` updated; startup fails if the two disagree.
