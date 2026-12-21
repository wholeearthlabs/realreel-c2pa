#!/usr/bin/env bash
#
# Promote an attested image (GHCR) to Artifact Registry and deploy it to Cloud
# Run. Shared by every deployable service here; DEPLOY_ENV picks which one.
#
# This is an IMAGE-ONLY deploy: env vars, secrets, the runtime service account,
# scaling, and IAM are all preserved from the current revision — `gcloud run
# deploy` only changes the fields you pass. Use the service's deploy doc when
# you need to change configuration, not just ship a new version.
#
# Three more settings, from a service's make target:
#   SETTINGS_FILE  a gcloud flags file to apply too, for a service that has one
#   DEPLOY_FLAGS   flags to pass on every deploy, which win over the file
#   GATE=1         run scripts/check-release-vuln-gate.mjs first
#
# It deploys the EXACT image the publish workflow built and attested, verifying
# SLSA provenance first, then copying GHCR -> Artifact Registry by digest (Cloud
# Run can't pull GHCR directly). The deployed bytes are the audited bytes.
#
# Usage:
#   DEPLOY_ENV=verifier/deploy.env scripts/deploy-service.sh verifier-v0.5.0 [-y]
#   make deploy-verifier  TAG=verifier-v0.5.0
#   make deploy-ocsp-leaf TAG=ocsp-leaf-v0.1.0
#   make deploy-ca-issuer TAG=ca-issuer-v0.1.0
#   make deploy-web-signer TAG=web-signer-v0.1.0 [SETTINGS=1]
#
# Prerequisites (one-time, on your machine):
#   - gcloud authenticated with deploy rights on the target project
#   - docker configured for Artifact Registry:
#       gcloud auth configure-docker <region>-docker.pkg.dev
#   - gh authenticated (for provenance verification)
#   - read access to the GHCR image. If the package is private, log docker in:
#       echo "$GHCR_TOKEN" | docker login ghcr.io -u <user> --password-stdin
#     (a token with read:packages), or make the package public on GitHub. A
#     public package also satisfies the "anyone can pull" transparency claim
#     and needs no login.

set -euo pipefail

ENV_FILE="${DEPLOY_ENV:-}"

die()  { printf '\033[31merror:\033[0m %s\n' "$*" >&2; exit 1; }
info() { printf '\033[36m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[33mwarn:\033[0m %s\n' "$*" >&2; }

[ -n "${ENV_FILE}" ] || die "set DEPLOY_ENV to the service's deploy.env (e.g.
  DEPLOY_ENV=verifier/deploy.env), or use that service's make target
  (make deploy-<service>), which sets it for you."
[ -f "${ENV_FILE}" ] || die "config not found: ${ENV_FILE}
  copy ${ENV_FILE}.example to ${ENV_FILE} and fill it in."
# shellcheck disable=SC1090
set -a; . "${ENV_FILE}"; set +a

# Supplied by the service's make target — it's fixed by that service's publish
# workflow, so it doesn't belong in a per-operator deploy.env.
[ -n "${TAG_PREFIX:-}" ] || die "no TAG_PREFIX — invoke via the service's make
  target (make deploy-<service>), or set TAG_PREFIX in ${ENV_FILE}"

# --- args ---
GIT_TAG="${1:-}"
[ -n "${GIT_TAG}" ] || die "usage: $(basename "$0") <${TAG_PREFIX}X.Y.Z> [-y]"
case "${GIT_TAG}" in
  "${TAG_PREFIX}"*) ;;
  *) die "tag must start with '${TAG_PREFIX}' (got '${GIT_TAG}')" ;;
esac
# VERSION is the bare semver the published image is tagged with
# (docker/metadata-action strips the prefix).
VERSION="${GIT_TAG#"${TAG_PREFIX}"}"
[ -n "${VERSION}" ] || die "tag '${GIT_TAG}' is just the prefix — no version after it"

ASSUME_YES=0
case "${2:-}" in -y|--yes) ASSUME_YES=1 ;; esac

if [ "${GATE:-}" = 1 ]; then
  info "release gate"
  node "$(dirname "$0")/check-release-vuln-gate.mjs" "${TAG_PREFIX%-v}" ||
    die "the release gate failed: see above (web-signer/DEPLOY.md, Release gate)"
fi

# --- required config ---
: "${GHCR_IMAGE:?set GHCR_IMAGE in deploy.env}"
: "${GAR_IMAGE:?set GAR_IMAGE in deploy.env}"
: "${GCP_PROJECT:?set GCP_PROJECT in deploy.env}"
: "${GCP_REGION:?set GCP_REGION in deploy.env}"
: "${CLOUD_RUN_SERVICE:?set CLOUD_RUN_SERVICE in deploy.env}"
: "${ATTEST_REPO:?set ATTEST_REPO in deploy.env}"
VERIFY_PROVENANCE="${VERIFY_PROVENANCE:-true}"
# One image can run as several services, named after the first.
CLOUD_RUN_SERVICE="${CLOUD_RUN_SERVICE}${SERVICE_SUFFIX:-}"

FLAGS=()
CONFIG="preserved from current revision"
if [ -n "${SETTINGS_FILE:-}" ]; then
  [ -f "${SETTINGS_FILE}" ] || die "settings not found: ${SETTINGS_FILE}
  copy ${SETTINGS_FILE}.example to ${SETTINGS_FILE} and fill it in."
  FLAGS+=("--flags-file=${SETTINGS_FILE}")
  CONFIG="from ${SETTINGS_FILE}"
fi
# shellcheck disable=SC2206 # plain flags, split on purpose
FLAGS+=(${DEPLOY_FLAGS:-})

# --- tooling preflight ---
command -v gcloud >/dev/null || die "gcloud not found on PATH"
command -v docker >/dev/null || die "docker not found on PATH"
docker buildx version >/dev/null 2>&1 || die "docker buildx not available (needed for registry-to-registry copy)"

# Confirm gcloud has an active credentialed account — the deploy runs as it.
# Local read, no network; fails fast here instead of deep in `gcloud run deploy`.
GCLOUD_ACCOUNT="$(gcloud auth list --filter=status:ACTIVE --format='value(account)' 2>/dev/null || true)"
[ -n "${GCLOUD_ACCOUNT}" ] || die "not authenticated with gcloud — run: gcloud auth login"

# An image-only deploy keeps the current revision's settings. A service without
# one would start with Cloud Run's defaults, which may be wide open.
if [ -z "${SETTINGS_FILE:-}" ]; then
  gcloud run services describe "${CLOUD_RUN_SERVICE}" --region="${GCP_REGION}" \
    --project="${GCP_PROJECT}" --format='value(metadata.name)' >/dev/null \
    || die "couldn't read ${CLOUD_RUN_SERVICE}. If this is its first deploy, apply its
  settings too (see the service's deploy doc)."
fi

# --- 1. resolve the immutable digest of the GHCR tag ---
info "Resolving digest of ${GHCR_IMAGE}:${VERSION}"
DIGEST="$(docker buildx imagetools inspect "${GHCR_IMAGE}:${VERSION}" --format '{{.Manifest.Digest}}')" \
  || die "could not read ${GHCR_IMAGE}:${VERSION}. Check, in order:
    - is '${GIT_TAG}' pushed and has its publish workflow finished?
    - if the GHCR package is private, log docker in:
        echo \"\$GHCR_TOKEN\" | docker login ghcr.io -u <user> --password-stdin"
[ -n "${DIGEST}" ] || die "empty digest for ${GHCR_IMAGE}:${VERSION}"

# --- 2. verify SLSA build provenance of the EXACT digest we'll ship ---
if [ "${VERIFY_PROVENANCE}" = "true" ]; then
  command -v gh >/dev/null || die "gh not found (needed for provenance verification; set VERIFY_PROVENANCE=false in deploy.env to skip)"
  # Supplied by the service's make target, like TAG_PREFIX.
  [ -n "${PUBLISH_WORKFLOW:-}" ] || die "no PUBLISH_WORKFLOW — invoke via the
  service's make target (make deploy-<service>)"
  # --repo alone accepts an image built by any workflow from any ref, such as a
  # manual run on an unreviewed branch. Pinning the release tag and the publish
  # workflow means only that workflow, run for this tag, produced what ships.
  info "Verifying build provenance of ${GHCR_IMAGE}@${DIGEST}: ${PUBLISH_WORKFLOW} at refs/tags/${GIT_TAG}"
  gh attestation verify "oci://${GHCR_IMAGE}@${DIGEST}" --repo "${ATTEST_REPO}" \
    --source-ref "refs/tags/${GIT_TAG}" \
    --signer-workflow "${ATTEST_REPO}/.github/workflows/${PUBLISH_WORKFLOW}" \
    || die "provenance verification FAILED for ${GHCR_IMAGE}@${DIGEST} — refusing to deploy"
else
  warn "Skipping provenance verification (VERIFY_PROVENANCE=${VERIFY_PROVENANCE})"
fi

# --- plan + confirm ---
cat <<EOF

  Deploy plan
    release tag  : ${GIT_TAG}
    source image : ${GHCR_IMAGE}:${VERSION}
    digest       : ${DIGEST}
    -> registry  : ${GAR_IMAGE}:${VERSION}
    -> service   : ${CLOUD_RUN_SERVICE}  (${GCP_PROJECT} / ${GCP_REGION})
    deploying as : ${GCLOUD_ACCOUNT}
    env/secrets  : ${CONFIG}

EOF
if [ "${ASSUME_YES}" -ne 1 ]; then
  read -r -p "Proceed? [y/N] " reply
  case "${reply}" in y|Y|yes|YES) ;; *) die "aborted" ;; esac
fi

# --- 3. copy GHCR -> Artifact Registry, by digest (exact attested bytes) ---
info "Copying image to Artifact Registry"
docker buildx imagetools create --tag "${GAR_IMAGE}:${VERSION}" "${GHCR_IMAGE}@${DIGEST}"

# --- 4. deploy by digest (immutable; ties the revision to specific bytes) ---
info "Deploying to Cloud Run"
gcloud run deploy "${CLOUD_RUN_SERVICE}" \
  --image="${GAR_IMAGE}@${DIGEST}" \
  --region="${GCP_REGION}" \
  --project="${GCP_PROJECT}" \
  ${FLAGS[@]+"${FLAGS[@]}"}

info "Deployed ${CLOUD_RUN_SERVICE} ${GIT_TAG} (${DIGEST})"
