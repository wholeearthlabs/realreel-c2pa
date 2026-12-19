# Transcoder image (Cloud Run). Build from the REPO ROOT:
#   docker build --platform linux/amd64 -f transcoder/Dockerfile .
# Pinned to linux/amd64, Cloud Run's arch, and to a base image digest, so a
# re-pushed tag can't change what runs.

FROM --platform=linux/amd64 node:24-trixie-slim@sha256:696012ce8fdf5dfaf5e4e65cfbfc0acb868dc62011226adcfb22e7f1b5e89cf7 AS builder
WORKDIR /app

COPY package.json package-lock.json ./
COPY transcoder/package.json ./transcoder/
RUN npm ci --ignore-scripts -w transcoder

COPY transcoder/tsconfig.json ./transcoder/
COPY transcoder/src ./transcoder/src
RUN npm run build -w transcoder

FROM --platform=linux/amd64 node:24-trixie-slim@sha256:696012ce8fdf5dfaf5e4e65cfbfc0acb868dc62011226adcfb22e7f1b5e89cf7 AS runtime
WORKDIR /app

# FFmpeg is GPL: a separate process, never linked into this Apache-2.0 code.
RUN apt-get update \
  && apt-get install -y --no-install-recommends ffmpeg imagemagick libjpeg-turbo-progs \
  && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
COPY transcoder/package.json ./transcoder/
RUN npm ci --omit=dev --ignore-scripts -w transcoder

COPY --from=builder /app/transcoder/dist ./transcoder/dist

USER node
ENV NODE_ENV=production
ENV PORT=8080
EXPOSE 8080
CMD ["node", "transcoder/dist/server.js"]
