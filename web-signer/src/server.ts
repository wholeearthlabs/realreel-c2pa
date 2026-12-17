// The service's routes, called only by RealReel edge functions.
//
//   check  { originalUrl }
//          → { ok: true, hasGps, width, height } or { ok: false, reason, detail }
//   sign   { originalUrl, outputUrl, rotation, mirrored, location, challenge }
//          → { outputPath, width, height, locationLabel }
//
// Errors are { errorCode, detail }: 400 for a bad request, 401, 422 for a photo
// this service won't sign, 502 when storage fails, 503 when a camera vendor's
// revocation service does, 500 otherwise.
//
// Videos take longer than a caller can wait, so these answer 202 and write their
// result to `resultUrl` (jobs.ts):
//
//   check-video  { originalUrl, resultUrl, stillsUrl }
//          → { hasGps, width, height, duration, stills }
//   sign-video   { originalUrl, resultUrl, outputUrl, coverUrl, clip, rotation,
//                  cover, location, challenge }
//          → { width, height, duration, locationLabel }

import { timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { LOCATION_LEVELS, type LocationLevel } from "@realreel/c2pa-trust-core";
import { loadTrustConfig, VerifyError } from "@realreel/verifier/original";
import * as Sentry from "@sentry/node";
import Fastify, { type FastifyError, type FastifyInstance } from "fastify";
import { loadConfig, type Config } from "./config.js";
import { SignerError } from "./errors.js";
import { JobQueue } from "./jobs.js";
import { initObservability, reportRefusal } from "./observability.js";
import type { PhotoEdits } from "./photo.js";
import { checkPhoto, signPhoto, type SignerDeps } from "./signer.js";
import { loadPemSigningKey } from "./signing-key.js";
import {
  downloadOriginal,
  parseStorageUrl,
  saveOriginal,
  uploadOutput,
  type StorageObject,
} from "./storage.js";
import { checkVideo, signVideo, type VideoEdits, type VideoFile } from "./video.js";

const CHECK_BODY = {
  type: "object",
  required: ["originalUrl"],
  additionalProperties: false,
  properties: { originalUrl: { type: "string" } },
};

const ROTATION = { enum: [0, 90, 180, 270] };
const CHALLENGE = { type: "string", pattern: "^[A-Za-z0-9+/=_-]{16,128}$" };

const SIGN_BODY = {
  type: "object",
  required: ["originalUrl", "outputUrl", "rotation", "mirrored", "location", "challenge"],
  additionalProperties: false,
  properties: {
    originalUrl: { type: "string" },
    outputUrl: { type: "string" },
    rotation: ROTATION,
    mirrored: { type: "boolean" },
    location: { enum: LOCATION_LEVELS },
    challenge: CHALLENGE,
  },
};

interface SignBody extends PhotoEdits {
  originalUrl: string;
  outputUrl: string;
  location: LocationLevel;
  challenge: string;
}

const CHECK_VIDEO_BODY = {
  type: "object",
  required: ["originalUrl", "resultUrl", "stillsUrl"],
  additionalProperties: false,
  properties: {
    originalUrl: { type: "string" },
    resultUrl: { type: "string" },
    stillsUrl: { type: ["string", "null"] },
  },
};

interface CheckVideoBody {
  originalUrl: string;
  resultUrl: string;
  stillsUrl: string | null;
}

const SECONDS = { type: "number", minimum: 0 };

const SIGN_VIDEO_BODY = {
  type: "object",
  required: [
    ...["originalUrl", "resultUrl", "outputUrl", "coverUrl"],
    ...["clip", "rotation", "cover", "location", "challenge"],
  ],
  additionalProperties: false,
  properties: {
    originalUrl: { type: "string" },
    resultUrl: { type: "string" },
    outputUrl: { type: "string" },
    coverUrl: { type: "string" },
    clip: {
      type: ["object", "null"],
      required: ["start", "end"],
      additionalProperties: false,
      properties: { start: SECONDS, end: SECONDS },
    },
    rotation: ROTATION,
    cover: SECONDS,
    location: { enum: LOCATION_LEVELS },
    challenge: CHALLENGE,
  },
};

interface SignVideoBody extends VideoEdits {
  originalUrl: string;
  resultUrl: string;
  outputUrl: string;
  coverUrl: string;
  location: LocationLevel;
  challenge: string;
}

export function buildServer(
  config: Config,
  deps: SignerDeps,
  jobs = new JobQueue(),
): FastifyInstance {
  const fastify = Fastify({
    logger: config.isProduction ? true : { transport: { target: "pino-pretty" } },
    bodyLimit: 64 * 1024,
    // Reject a wrong type instead of converting it.
    ajv: { customOptions: { coerceTypes: false, removeAdditional: false } },
  });

  // Before the body is parsed. Every route but liveness needs the secret.
  const expected = Buffer.from(`Bearer ${config.sharedSecret}`);
  fastify.addHook("onRequest", async (req, reply) => {
    if (req.routeOptions.url === "/healthz") return;
    const given = Buffer.from(req.headers.authorization ?? "");
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
      return reply.status(401).send({ errorCode: "UNAUTHORIZED" });
    }
  });

  fastify.get("/healthz", async () => ({ ok: true }));

  /** Describes the request on any Sentry event. */
  function describe(original: StorageObject, options: object): void {
    Sentry.setUser({ id: original.path.split("/")[0] });
    Sentry.setContext("upload", { original: original.path, ...options });
  }

  async function receiveOriginal(original: StorageObject, options: object = {}): Promise<Buffer> {
    describe(original, options);
    const bytes = await downloadOriginal(original, config.maxPhotoBytes);
    describe(original, { ...options, bytes: bytes.length });
    return bytes;
  }

  /** Downloads the original to its own folder, deleted when `work` is done. */
  async function withVideo<T>(original: StorageObject, work: (file: VideoFile) => Promise<T>): Promise<T> {
    const dir = await mkdtemp(join(tmpdir(), "web-signer-"));
    try {
      const path = join(dir, "original");
      await saveOriginal(original, config.maxVideoBytes, path);
      const title = basename(original.path);
      const mimeType = title.endsWith(".mov") ? "video/quicktime" : "video/mp4";
      return await work({ path, mimeType, title });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }

  fastify.post<{ Body: { originalUrl: string } }>(
    "/check",
    { schema: { body: CHECK_BODY } },
    async (req) => {
      const original = parseStorageUrl(req.body.originalUrl, "photo", config);
      return checkPhoto(await receiveOriginal(original), deps.trustConfig);
    },
  );

  fastify.post<{ Body: SignBody }>("/sign", { schema: { body: SIGN_BODY } }, async (req) => {
    const { originalUrl, outputUrl, rotation, mirrored, location, challenge } = req.body;
    const original = parseStorageUrl(originalUrl, "photo", config);
    const output = parseStorageUrl(outputUrl, "output", config);
    const { jpeg, ...signed } = await signPhoto(
      {
        original: {
          bytes: await receiveOriginal(original, {
            output: output.path,
            rotation,
            mirrored,
            location,
          }),
          title: basename(original.path),
        },
        outputTitle: basename(output.path),
        edits: { rotation, mirrored },
        location,
        challenge,
      },
      deps,
    );
    await uploadOutput(output, jpeg, "image/jpeg");
    return { outputPath: output.path, ...signed };
  });

  fastify.post<{ Body: CheckVideoBody }>(
    "/check-video",
    { schema: { body: CHECK_VIDEO_BODY } },
    async (req, reply) => {
      const original = parseStorageUrl(req.body.originalUrl, "video", config);
      const result = parseStorageUrl(req.body.resultUrl, "report", config);
      const stills = req.body.stillsUrl && parseStorageUrl(req.body.stillsUrl, "report", config);
      jobs.add(result, () => {
        describe(original, { stills: !!stills });
        return withVideo(original, async (file) => {
          const checked = await checkVideo(file, !!stills, deps);
          if (!stills || !checked.stills) return { ...checked, stills: null };
          const { sheet, ...layout } = checked.stills;
          await uploadOutput(stills, sheet, "image/jpeg");
          return { ...checked, stills: layout };
        });
      });
      return reply.status(202).send({});
    },
  );

  fastify.post<{ Body: SignVideoBody }>(
    "/sign-video",
    { schema: { body: SIGN_VIDEO_BODY } },
    async (req, reply) => {
      const { originalUrl, resultUrl, outputUrl, coverUrl, location, challenge, ...edits } = req.body;
      const original = parseStorageUrl(originalUrl, "video", config);
      const result = parseStorageUrl(resultUrl, "report", config);
      const output = parseStorageUrl(outputUrl, "output", config);
      const coverOutput = parseStorageUrl(coverUrl, "output", config);
      jobs.add(result, () => {
        describe(original, { output: output.path, ...edits, location });
        return withVideo(original, async (file) => {
          const { mp4, cover, ...signed } = await signVideo(
            { original: file, outputTitle: basename(output.path), edits, location, challenge },
            deps,
          );
          await uploadOutput(coverOutput, cover, "image/jpeg");
          await uploadOutput(output, mp4, "video/mp4");
          return signed;
        });
      });
      return reply.status(202).send({});
    },
  );

  fastify.setErrorHandler((err: FastifyError | SignerError | VerifyError, _req, reply) => {
    if (err instanceof SignerError || err instanceof VerifyError) {
      const { code: errorCode, detail } = err;
      const status = reportRefusal(err);
      reply.log.warn({ errorCode, detail }, "refused");
      return reply.status(status).send({ errorCode, detail });
    }
    if (err.statusCode !== undefined && err.statusCode < 500) {
      return reply.status(err.statusCode).send({ errorCode: "BAD_REQUEST", detail: err.message });
    }
    Sentry.captureException(err);
    reply.log.error(err);
    return reply.status(500).send({ errorCode: "SIGNER_UNAVAILABLE" });
  });

  return fastify;
}

async function main(): Promise<void> {
  const config = loadConfig();
  initObservability(config);
  const { version } = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  ) as { version: string };
  const jobs = new JobQueue();
  const fastify = buildServer(
    config,
    {
      trustConfig: await loadTrustConfig(config.trustSourcesPath, config),
      networkRevocation: config.networkRevocation,
      key: await loadPemSigningKey(config.signingCertChainPath, config.signingKeyPath),
      geocodingApiKey: config.geocodingApiKey,
      transcoderUrl: config.transcoderUrl,
      maxClipSeconds: config.maxClipSeconds,
      version,
    },
    jobs,
  );
  // Cloud Run allows 10 seconds. Anyone waiting on a video hears now instead of
  // timing out.
  process.once("SIGTERM", () => void jobs.stop().finally(() => process.exit(0)));
  fastify.log.info(
    { networkRevocation: config.networkRevocation, placeLabels: !!config.geocodingApiKey },
    "web-signer configured",
  );
  await fastify.listen({ port: config.port, host: "0.0.0.0" });
}

if (import.meta.main) {
  await main().catch(async (e: unknown) => {
    Sentry.captureException(e);
    await Sentry.flush(2000);
    console.error(e);
    process.exit(1);
  });
}
