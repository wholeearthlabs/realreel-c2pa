# Convenience targets for the realreel-c2pa monorepo.
#
# npm and Deno are the canonical interfaces; these targets just wrap them so
# there's one entry point across the Node workspaces (trust-core, verifier,
# web-signer, transcoder, native) and the Deno workspace (ca).

.PHONY: test test-trust-core test-verifier test-ca lint lint-fix typecheck verify-trust-anchors verify-tsa-list verify-attestation-roots verifier-dev web-signer-dev transcoder-dev deploy-verifier rollback-verifier deploy-ocsp-leaf rollback-ocsp-leaf deploy-ca-issuer rollback-ca-issuer deploy-web-signer rollback-web-signer deploy-web-signer-video rollback-web-signer-video check-web-signer-video deploy-transcoder rollback-transcoder check-transcoder deploy-transcoder-video rollback-transcoder-video check-transcoder-video

# Run every test suite.
test:
	npm test

test-trust-core:
	npm run test:trust-core

test-verifier:
	npm run test:verifier

test-ca:
	npm run test:ca

# Lint every workspace: the Deno services, the native bridge, trust-core, verifier,
# web-signer, transcoder.
lint:
	npm run lint

lint-fix:
	npm run lint:fix

# Typecheck the verifier (src) and the native TypeScript bridge.
typecheck:
	npm run typecheck:verifier
	cd native && npx tsc --noEmit

# Validate the vendored trust-anchor PEM chains.
verify-trust-anchors:
	cd verifier && npx tsx scripts/audit-trust-anchors.ts

# Check the vendored C2PA TSA Trust List against upstream.
verify-tsa-list:
	cd verifier && npx tsx scripts/audit-tsa-list.ts

# Watch the pinned enrollment attestation roots (Google + Apple) for expiry.
verify-attestation-roots:
	cd ca && deno run --quiet --allow-read --allow-env --allow-net scripts/audit-attestation-roots.ts

# Run the verifier locally. Expects a local Postgres reachable at the URL below
# with the verifier schema applied. For anything real, copy verifier/.env.example
# and supply your own values.
verifier-dev:
	cd verifier && \
		DATABASE_URL="postgres://postgres:postgres@127.0.0.1:54322/postgres" \
		VERIFIER_SHARED_SECRET="dev-shared-secret-not-for-prod" \
		ASSET_STORAGE_HOST_REGEX="^http://(127\.0\.0\.1|localhost):54321/storage/v1/object/sign/" \
		ASSET_STORAGE_HOST_ALLOWLIST="127.0.0.1:54321,localhost:54321" \
		PORT=8787 \
		npm run dev

# Run the web-signer locally, signing with a throwaway certificate. The local
# verifier accepts its uploads only with web-signer/dev-certs/root.pem trusted.
# Videos need `make transcoder-dev` running too.
web-signer-dev:
	npm run build -w trust-core -w verifier -w transcoder
	test -f web-signer/dev-certs/chain.pem || npm run dev-certs -w web-signer
	cd web-signer && \
		WEB_SIGNER_SHARED_SECRET="dev-shared-secret-not-for-prod" \
		WATERMARK_SIGNER_SECRET="dev-watermark-secret-not-for-prod" \
		WATERMARK_HMAC="dev-watermark-hmac-not-for-prod" \
		ASSET_STORAGE_HOST_ALLOWLIST="127.0.0.1:54321,localhost:54321" \
		SIGNING_CERT_CHAIN_PATH=dev-certs/chain.pem \
		SIGNING_KEY_PATH=dev-certs/key.pem \
		TRANSCODER_URL=http://127.0.0.1:8791 \
		PORT=8790 \
		npm run dev

# Run the transcoder locally. Needs ffmpeg with libx264, libx265 and zscale.
transcoder-dev:
	cd transcoder && PORT=8791 npm run dev

# Promote an already-published, attested image (GHCR) to Artifact Registry and
# deploy it to Cloud Run. Image-only — env/secrets are preserved from the current
# revision. Config lives in <service>/deploy.env (copy from deploy.env.example).
# Pass YES=1 to skip the confirmation prompt.
#   make deploy-verifier  TAG=verifier-v0.5.0
#   make deploy-ocsp-leaf TAG=ocsp-leaf-v0.1.0
#   make deploy-ca-issuer TAG=ca-issuer-v0.1.0
# TAG_PREFIX and PUBLISH_WORKFLOW are set here, not in deploy.env: both are
# fixed by the service's publish workflow (its file name, tag trigger and
# metadata-action pattern), all tracked, so they belong beside it, not in a
# gitignored per-operator file.
deploy-verifier:
	@test -n "$(TAG)" || { echo "usage: make deploy-verifier TAG=<verifier-tag>   e.g. verifier-v0.5.0"; exit 1; }
	TAG_PREFIX=verifier-v PUBLISH_WORKFLOW=publish-verifier-image.yml DEPLOY_ENV=verifier/deploy.env scripts/deploy-service.sh "$(TAG)" $(if $(YES),-y,)

deploy-ocsp-leaf:
	@test -n "$(TAG)" || { echo "usage: make deploy-ocsp-leaf TAG=<ocsp-leaf-tag>   e.g. ocsp-leaf-v0.1.0"; exit 1; }
	TAG_PREFIX=ocsp-leaf-v PUBLISH_WORKFLOW=publish-ocsp-leaf-image.yml DEPLOY_ENV=ocsp-leaf/deploy.env scripts/deploy-service.sh "$(TAG)" $(if $(YES),-y,)

deploy-ca-issuer:
	@test -n "$(TAG)" || { echo "usage: make deploy-ca-issuer TAG=<ca-issuer-tag>   e.g. ca-issuer-v0.1.0"; exit 1; }
	TAG_PREFIX=ca-issuer-v PUBLISH_WORKFLOW=publish-ca-issuer-image.yml DEPLOY_ENV=ca/issuer/deploy.env scripts/deploy-service.sh "$(TAG)" $(if $(YES),-y,)

# The web-signer and the transcoder each run as two services from one image, the
# second named with -video (web-signer/DEPLOY.md). SETTINGS=1 also applies the
# service's settings file, as the first deploy must. The last three services are
# private: their flags are passed, and then checked, every time.
#   make deploy-web-signer       TAG=web-signer-v0.1.0 [SETTINGS=1]
#   make deploy-web-signer-video TAG=web-signer-v0.1.0 [SETTINGS=1]
#   make deploy-transcoder       TAG=transcoder-v0.1.0 [SETTINGS=1]
#   make deploy-transcoder-video TAG=transcoder-v0.1.0 [SETTINGS=1]
WEB_SIGNER := GATE=1 TAG_PREFIX=web-signer-v PUBLISH_WORKFLOW=publish-web-signer-image.yml DEPLOY_ENV=web-signer/deploy.env
TRANSCODER := GATE=1 TAG_PREFIX=transcoder-v PUBLISH_WORKFLOW=publish-transcoder-image.yml DEPLOY_ENV=transcoder/deploy.env
PRIVATE := --no-allow-unauthenticated --invoker-iam-check
DEPLOY = scripts/deploy-service.sh "$(TAG)" $(if $(YES),-y,)

deploy-web-signer:
	@test -n "$(TAG)" || { echo "usage: make $@ TAG=web-signer-v0.1.0"; exit 1; }
	$(WEB_SIGNER) SETTINGS_FILE=$(if $(SETTINGS),web-signer/settings.yaml) $(DEPLOY)

deploy-web-signer-video:
	@test -n "$(TAG)" || { echo "usage: make $@ TAG=web-signer-v0.1.0"; exit 1; }
	$(WEB_SIGNER) SERVICE_SUFFIX=-video SETTINGS_FILE=$(if $(SETTINGS),web-signer/settings-video.yaml) \
		DEPLOY_FLAGS="$(PRIVATE) --ingress=internal" $(DEPLOY)
	@$(MAKE) --no-print-directory check-web-signer-video

deploy-transcoder:
	@test -n "$(TAG)" || { echo "usage: make $@ TAG=transcoder-v0.1.0"; exit 1; }
	$(TRANSCODER) SETTINGS_FILE=$(if $(SETTINGS),transcoder/settings.yaml) \
		DEPLOY_FLAGS="$(PRIVATE) --ingress=all" $(DEPLOY)
	@$(MAKE) --no-print-directory check-transcoder

deploy-transcoder-video:
	@test -n "$(TAG)" || { echo "usage: make $@ TAG=transcoder-v0.1.0"; exit 1; }
	$(TRANSCODER) SERVICE_SUFFIX=-video SETTINGS_FILE=$(if $(SETTINGS),transcoder/settings-video.yaml) \
		DEPLOY_FLAGS="$(PRIVATE) --ingress=all" $(DEPLOY)
	@$(MAKE) --no-print-directory check-transcoder-video

# Check that a private service still is. Changes nothing.
check-web-signer-video:
	@DEPLOY_ENV=web-signer/deploy.env SERVICE_SUFFIX=-video INGRESS=internal PROBE=/jobs/sign-video scripts/check-private-service.sh

check-transcoder:
	@DEPLOY_ENV=transcoder/deploy.env INGRESS=all PROBE=/transcode scripts/check-private-service.sh

check-transcoder-video:
	@DEPLOY_ENV=transcoder/deploy.env SERVICE_SUFFIX=-video INGRESS=all PROBE=/transcode scripts/check-private-service.sh

# Roll Cloud Run traffic back to a known-good revision. No REV lists revisions.
#   make rollback-verifier                                    # list
#   make rollback-verifier  REV=realreel-verifier-00007-abc   # shift traffic
#   make rollback-ocsp-leaf [REV=realreel-ocsp-leaf-00007-abc]
#   make rollback-ca-issuer [REV=realreel-ca-issuer-00007-abc]
#   and the same for web-signer, web-signer-video, transcoder, transcoder-video
rollback-verifier:
	DEPLOY_ENV=verifier/deploy.env scripts/rollback-service.sh $(REV)

rollback-ocsp-leaf:
	DEPLOY_ENV=ocsp-leaf/deploy.env scripts/rollback-service.sh $(REV)

rollback-ca-issuer:
	DEPLOY_ENV=ca/issuer/deploy.env scripts/rollback-service.sh $(REV)

rollback-web-signer:
	DEPLOY_ENV=web-signer/deploy.env scripts/rollback-service.sh $(REV)

rollback-web-signer-video:
	DEPLOY_ENV=web-signer/deploy.env SERVICE_SUFFIX=-video scripts/rollback-service.sh $(REV)
	@$(if $(REV),$(MAKE) --no-print-directory check-web-signer-video)

rollback-transcoder:
	DEPLOY_ENV=transcoder/deploy.env scripts/rollback-service.sh $(REV)
	@$(if $(REV),$(MAKE) --no-print-directory check-transcoder)

rollback-transcoder-video:
	DEPLOY_ENV=transcoder/deploy.env SERVICE_SUFFIX=-video scripts/rollback-service.sh $(REV)
	@$(if $(REV),$(MAKE) --no-print-directory check-transcoder-video)
