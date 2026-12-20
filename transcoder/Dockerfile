# Transcoder image (Cloud Run). Build from the REPO ROOT:
#   docker build --platform linux/amd64 -f transcoder/Dockerfile .
# Pinned to linux/amd64, Cloud Run's arch, and to a base image digest, so a
# re-pushed tag can't change what runs.

FROM --platform=linux/amd64 node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS builder
WORKDIR /app

COPY package.json package-lock.json ./
COPY transcoder/package.json ./transcoder/
RUN npm ci --ignore-scripts -w transcoder

COPY transcoder/tsconfig.json ./transcoder/
COPY transcoder/src ./transcoder/src
RUN npm run build -w transcoder

FROM --platform=linux/amd64 node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS runtime
WORKDIR /app

# FFmpeg is GPL: a separate process, never linked into this Apache-2.0 code.
RUN apt-get update \
  && apt-get install -y --no-install-recommends ffmpeg imagemagick libjpeg-turbo-progs \
  && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
COPY transcoder/package.json ./transcoder/
RUN npm ci --omit=dev --ignore-scripts -w transcoder \
  && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

COPY --from=builder /app/transcoder/dist ./transcoder/dist

USER node
ENV NODE_ENV=production
ENV PORT=8080
EXPOSE 8080
CMD ["node", "transcoder/dist/server.js"]
