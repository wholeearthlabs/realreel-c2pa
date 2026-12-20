# Web-signer image (Cloud Run), for both of its services. Build from the REPO ROOT:
#   docker build --platform linux/amd64 -f web-signer/Dockerfile .
# Pinned to linux/amd64: that is Cloud Run's arch and the one c2pa-node's package
# carries, which --ignore-scripts leaves as it is. Pinned to a base image digest,
# so a re-pushed tag can't change what signs.

FROM --platform=linux/amd64 node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS builder
WORKDIR /app

COPY package.json package-lock.json ./
COPY trust-core/package.json ./trust-core/
COPY verifier/package.json ./verifier/
COPY transcoder/package.json ./transcoder/
COPY web-signer/package.json ./web-signer/
RUN npm ci --ignore-scripts -w trust-core -w verifier -w transcoder -w web-signer

COPY trust-core/tsconfig.json trust-core/tsconfig.cjs.json trust-core/tsconfig.esm.json ./trust-core/
COPY trust-core/src ./trust-core/src
COPY trust-core/scripts ./trust-core/scripts
COPY verifier/tsconfig.json ./verifier/
COPY verifier/src ./verifier/src
COPY transcoder/tsconfig.json ./transcoder/
COPY transcoder/src ./transcoder/src
COPY web-signer/tsconfig.json ./web-signer/
COPY web-signer/src ./web-signer/src
RUN npm run build -w trust-core -w verifier -w transcoder -w web-signer

FROM --platform=linux/amd64 node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS runtime
WORKDIR /app

COPY package.json package-lock.json ./
COPY trust-core/package.json ./trust-core/
COPY verifier/package.json ./verifier/
COPY transcoder/package.json ./transcoder/
COPY web-signer/package.json ./web-signer/
RUN npm ci --omit=dev --ignore-scripts -w trust-core -w verifier -w transcoder -w web-signer \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

COPY --from=builder /app/trust-core/dist ./trust-core/dist
COPY --from=builder /app/verifier/dist ./verifier/dist
COPY --from=builder /app/transcoder/dist ./transcoder/dist
COPY --from=builder /app/web-signer/dist ./web-signer/dist
# The trust roots are part of the image, as in the verifier's.
COPY verifier/trust-sources.yaml ./verifier/
COPY verifier/trust-sources ./verifier/trust-sources

USER node
ENV NODE_ENV=production
ENV PORT=8080
EXPOSE 8080
# Node opens only TLS 1.3 connections. The timestamp and OCSP requests come from
# c2pa-rs and are not affected.
CMD ["node", "--tls-min-v1.3", "web-signer/dist/server.js"]
