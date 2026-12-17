// The service's routes, called only by RealReel edge functions.
//
//   check          { originalUrl } a photo, or
//   check-outline  { mimeType, outline } a video without its media data, in base64
//          → { ok: true, hasGps, width, height } or { ok: false, reason, detail }
//            with a video's duration
//   sign           { originalUrl, outputUrl, rotation, mirrored, location, challenge }
//          → { outputPath, width, height, locationLabel }
//
// Errors are { errorCode, detail }: 400 for a bad request, 401, 422 for a photo
// this service won't sign, 502 when storage fails, 503 when a camera vendor's
// revocation service does, 500 otherwise.
//
// The routes that need the whole video are in video-jobs.ts.

import { timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { LOCATION_LEVELS, type LocationLevel } from "@realreel/c2pa-trust-core";
import { loadTrustConfig, VerifyError } from "@realreel/verifier/original";
import * as Sentry from "@sentry/node";
import Fastify, { type FastifyError, type FastifyInstance } from "fastify";
import { fromCa, fromFile, holdCertificate } from "./certificate.js";
import { loadConfig, type Config } from "./config.js";
import { SignerError } from "./errors.js";
import { metadataServer } from "./google.js";
import { kmsKey } from "./kms.js";
import { describeUpload, initObservability, reportRefusal } from "./observability.js";
import type { PhotoEdits } from "./photo.js";
import { CHALLENGE, ROTATION } from "./schemas.js";
import { checkPhoto, signPhoto, type SignerDeps } from "./signer.js";
import { pemKey, signingKey } from "./signing-key.js";
import { downloadOriginal, parseStorageUrl, uploadOutput, type StorageObject } from "./storage.js";
import { cloudTasks, type AddTask } from "./tasks.js";
import { checkOutline, type VideoFile } from "./video.js";
import { acceptVideoJobs, runVideoJobs } from "./video-jobs.js";

const CHECK_BODY = {
  type: "object",
  required: ["originalUrl"],
  additionalProperties: false,
  properties: { originalUrl: { type: "string" } },
};

/** Room for several hours of video, whose outline grows by about 1 MB each ten minutes. */
const MAX_OUTLINE_BODY_BYTES = 24 * 1024 * 1024;
const OUTLINE_BODY = {
  type: "object",
  required: ["mimeType", "outline"],
  additionalProperties: false,
  properties: {
    mimeType: { enum: ["video/mp4", "video/quicktime"] },
    outline: { type: "string" },
  },
};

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

export function buildServer(config: Config, deps: SignerDeps): FastifyInstance {
  const fastify = Fastify({
    logger: config.isProduction ? true : { transport: { target: "pino-pretty" } },
    bodyLimit: 64 * 1024,
    // Reject a wrong type instead of converting it.
    ajv: { customOptions: { coerceTypes: false, removeAdditional: false } },
  });

  fastify.get("/healthz", async () => ({ ok: true }));
  if (config.role !== "video") {
    const { sharedSecret } = config;
    if (!sharedSecret) throw new Error("no shared secret");
    requireSecret(fastify, sharedSecret);
    addRoutes(fastify, config, deps);
    const toItself: AddTask = async (route, payload) => {
      const headers = { authorization: `Bearer ${sharedSecret}` };
      fastify
        .inject({ method: "POST", url: `/jobs/${route}`, headers, payload })
        .catch((e: unknown) => fastify.log.error(e));
    };
    acceptVideoJobs(fastify, config, config.videoQueue ? cloudTasks(config.videoQueue, metadataServer()) : toItself);
  }
  if (config.role !== "main") runVideoJobs(fastify, config, deps);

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

/** On every route but liveness, before the body is parsed. */
function requireSecret(fastify: FastifyInstance, secret: string): void {
  const expected = Buffer.from(`Bearer ${secret}`);
  fastify.addHook("onRequest", async (req, reply) => {
    if (req.routeOptions.url === "/healthz") return;
    const given = Buffer.from(req.headers.authorization ?? "");
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
      return reply.status(401).send({ errorCode: "UNAUTHORIZED" });
    }
  });
}

/** The routes answered at once. */
function addRoutes(fastify: FastifyInstance, config: Config, deps: SignerDeps): void {
  async function receiveOriginal(original: StorageObject, options: object = {}): Promise<Buffer> {
    describeUpload(original, options);
    const bytes = await downloadOriginal(original, config.maxPhotoBytes);
    describeUpload(original, { ...options, bytes: bytes.length });
    return bytes;
  }

  fastify.post<{ Body: { originalUrl: string } }>(
    "/check",
    { schema: { body: CHECK_BODY } },
    async (req) => {
      const original = parseStorageUrl(req.body.originalUrl, "photo", config);
      return checkPhoto(await receiveOriginal(original), deps.trustConfig);
    },
  );

  fastify.post<{ Body: { mimeType: VideoFile["mimeType"]; outline: string } }>(
    "/check-outline",
    { schema: { body: OUTLINE_BODY }, bodyLimit: MAX_OUTLINE_BODY_BYTES },
    async ({ body: { mimeType, outline } }) =>
      checkOutline({ buffer: Buffer.from(outline, "base64"), mimeType }, deps.trustConfig),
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
}

async function main(): Promise<void> {
  const config = loadConfig();
  initObservability(config);
  const { version } = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  ) as { version: string };
  const google = metadataServer();
  const { signingKey: keyAt, signingCertificate: certificateFrom } = config;
  const key = "kmsKey" in keyAt ? await kmsKey(keyAt.kmsKey, google) : await pemKey(keyAt.path);
  const certificate = holdCertificate(
    "caUrl" in certificateFrom
      ? fromCa(certificateFrom.caUrl, key, google)
      : await fromFile(certificateFrom.path, key),
    key,
  );
  const fastify = buildServer(config, {
    trustConfig: await loadTrustConfig(config.trustSourcesPath, config),
    networkRevocation: config.networkRevocation,
    key: signingKey(key, certificate.chain),
    geocodingApiKey: config.geocodingApiKey,
    transcoderUrl: config.transcoderUrl,
    idToken: config.isProduction ? google.idToken : undefined,
    maxClipSeconds: config.maxClipSeconds,
    version,
  });
  fastify.log.info(
    {
      role: config.role,
      networkRevocation: config.networkRevocation,
      placeLabels: !!config.geocodingApiKey,
      key: "kmsKey" in keyAt ? "Cloud KMS" : "file",
      certificate: "caUrl" in certificateFrom ? "CA issuer" : "file",
    },
    "web-signer configured",
  );
  // Doesn't hold up startup: only signing needs it, and waits for it.
  void certificate.refresh();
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
