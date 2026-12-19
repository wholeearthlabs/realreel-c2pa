#!/usr/bin/env bash
#
# Check that a Cloud Run service which only other Google services call is private:
# its invoker check is on, its ingress is INGRESS, its IAM policy names only the
# project's own service accounts, and it refuses a call without a token. Changes
# nothing. Runs after every deploy and rollback of such a service; fails on
# anything unexpected.
#
# Usage:
#   make check-web-signer-video
#   DEPLOY_ENV=transcoder/deploy.env INGRESS=all PROBE=/transcode \
#     scripts/check-private-service.sh

set -euo pipefail

die() { printf '\033[31mNOT PRIVATE:\033[0m %s\n' "$*" >&2; exit 1; }
ok()  { printf '  ok  %s\n' "$*"; }

: "${DEPLOY_ENV:?set DEPLOY_ENV, or use the make target}"
: "${INGRESS:?set INGRESS to the expected ingress, or use the make target}"
: "${PROBE:?set PROBE to a POST route of the service, or use the make target}"
# shellcheck disable=SC1090
set -a; . "${DEPLOY_ENV}"; set +a
SERVICE="${CLOUD_RUN_SERVICE:?set CLOUD_RUN_SERVICE in deploy.env}${SERVICE_SUFFIX:-}"
WHERE=(--region="${GCP_REGION:?set GCP_REGION in deploy.env}" --project="${GCP_PROJECT:?set GCP_PROJECT in deploy.env}")
command -v jq >/dev/null || die "can't tell: jq not found on PATH"

printf '\033[36m==>\033[0m Checking that %s is private\n' "${SERVICE}"

service="$(gcloud run services describe "${SERVICE}" "${WHERE[@]}" --format=json)" \
  || die "can't tell: couldn't read ${SERVICE}"
setting() { jq -r --arg key "run.googleapis.com/$1" '.metadata.annotations[$key] // ""' <<<"${service}"; }

disabled="$(setting invoker-iam-disabled)"
case "${disabled}" in
  ""|false|False) ok "invoker check on" ;;
  *) die "the invoker check is off (invoker-iam-disabled is '${disabled}')" ;;
esac

ingress="$(setting ingress)"
[ "${ingress}" = "${INGRESS}" ] || die "ingress is '${ingress}', not '${INGRESS}'"
ok "ingress ${ingress}"

policy="$(gcloud run services get-iam-policy "${SERVICE}" "${WHERE[@]}" --format=json)" \
  || die "can't tell: couldn't read the IAM policy of ${SERVICE}"
others="$(jq -r --arg own "@${GCP_PROJECT}.iam.gserviceaccount.com" \
  '[.bindings[]? | .role as $role | .members[]? | select((startswith("serviceAccount:") and endswith($own)) | not) | "\(.) has \($role)"] | join(", ")' <<<"${policy}")" \
  || die "can't tell: couldn't parse the IAM policy of ${SERVICE}"
[ -z "${others}" ] || die "${others}"
ok "only this project's service accounts in its IAM policy"

# Google refuses with an HTML page. The service itself never answers with one.
url="$(jq -r '.status.url // ""' <<<"${service}")"
[ -n "${url}" ] || die "can't tell: ${SERVICE} has no URL"
answer="$(curl -sS -o /dev/null -w '%{http_code} %{content_type}' --max-time 60 \
  -X POST -H 'content-type: application/json' -d '{}' "${url}${PROBE}")" \
  || die "can't tell: the call to ${url} failed"
case "${answer}" in
  "403 text/html"*|"404 text/html"*) ok "a call without a token is refused (${answer%% *})" ;;
  *) die "a call without a token got '${answer}'" ;;
esac
