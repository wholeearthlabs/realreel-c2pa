# Certificate issuer (Cloud Run). Build from the REPO ROOT:
#   docker build -f ca/issuer/Dockerfile -t realreel-ca-issuer .
# The base is pinned by digest so a re-pushed tag can't change what signs.
FROM denoland/deno:2.9.8@sha256:a0d88a7fcbd44f062cba2748e19df67d30290ad12aa203c7c1e0b12462c483f0

WORKDIR /app

# Exactly the issuance import graph (`deno info ca/issuer/main.ts`) plus the
# baked-in Claim Signing CA.
COPY ca/deno.json ca/deno.lock ca/
COPY ca/_shared/import_map.json ca/_shared/auth.ts ca/_shared/config.ts \
     ca/_shared/cors.ts ca/_shared/kms.ts ca/_shared/rate_limit.ts \
     ca/_shared/
COPY ca/_shared/attestation/android.ts \
     ca/_shared/attestation/android_revocation.ts \
     ca/_shared/attestation/apple.ts ca/_shared/attestation/pki.ts \
     ca/_shared/attestation/roots.ts \
     ca/_shared/attestation/
COPY ca/register-signing-key/index.ts ca/register-signing-key/
COPY ca/issuer/main.ts ca/issuer/rate_limit.ts ca/issuer/web_leaf.ts ca/issuer/
COPY ocsp-leaf/relay-auth.ts ocsp-leaf/
COPY verifier/trust-sources/realreel/realreel-claim-signing-ca.pem \
     verifier/trust-sources/realreel/

WORKDIR /app/ca
# Strictly from deno.lock: fails instead of resolving anything new.
RUN deno install --frozen --entrypoint issuer/main.ts

# Network is limited to the listener, the metadata server (KMS token), Cloud
# KMS, Google's attestation revocation list and ID-token keys, and the host in
# SUPABASE_URL.
# --cached-only: nothing is fetched as code at runtime.
CMD ["sh", "-c", "h=${SUPABASE_URL#*://}; exec deno run --cached-only --allow-env --allow-read=/app/verifier/trust-sources/realreel/realreel-claim-signing-ca.pem --allow-net=0.0.0.0:${PORT:-8080},metadata.google.internal,cloudkms.googleapis.com,android.googleapis.com,www.googleapis.com,${h%%/*} issuer/main.ts"]
