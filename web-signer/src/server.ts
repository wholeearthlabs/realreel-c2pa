// The service's routes, called only by RealReel edge functions.
//
//   check          { originalUrl } a photo, or
//   check-outline  { mimeType, outline } a video without its media data, in base64
//          → { ok: true, hasGps, width, height } or { ok: false, reason, detail }
//            with a video's duration
//   sign           { originalUrl, outputUrl, rotation, mirrored, location, challenge }
//          → { outputPath, width, height, locationLabel }
//   watermark      a shared copy, for the watermark service alone, which
//                  passes on the app's request and answers with what this sends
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
import { checkToken, CopyCache, makeCopy, type CopyRequest } from "./copy.js";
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

const URL_FIELD = { type: "string", maxLength: 2048 };
const COPY_BODY = {
  type: "object",
  required: ["mediaId", "mediaUrl", "username", "url", "token"],
  additionalProperties: false,
  properties: {
    mediaId: { type: "string", maxLength: 64 },
    mediaUrl: URL_FIELD,
    avatarUrl: { anyOf: [URL_FIELD, { type: "null" }] },
    username: { type: "string", pattern: "^@[\\w.-]{1,59}$" },
    url: URL_FIELD,
    token: { type: "string", maxLength: 256 },
    qrEnabled: { type: "boolean" },
    progress: { type: "boolean" },
  },
};

// The app's lib/watermarkStream.ts reads this: lines of JSON, then after
// `ready` exactly `size` bytes of the file.
const STREAM_CONTENT_TYPE = "application/vnd.realreel.watermark-stream";
const HEARTBEAT_MS = 2_000;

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
    const { sharedSecret, watermark } = config;
    if (!sharedSecret || !watermark) throw new Error("no shared secret");
    requireSecret(fastify, sharedSecret, watermark.secret);
    addRoutes(fastify, config, deps);
    addCopyRoute(fastify, config, watermark.tokenKey, deps);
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

/** On every route but liveness, before the body is parsed. The watermark
 * service is public, so its secret opens its route alone. */
function requireSecret(fastify: FastifyInstance, secret: string, watermarkSecret: string): void {
  const bearer = (value: string) => Buffer.from(`Bearer ${value}`);
  fastify.addHook("onRequest", async (req, reply) => {
    const route = req.routeOptions.url;
    if (route === "/healthz") return;
    const expected = bearer(route === "/watermark" ? watermarkSecret : secret);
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

function addCopyRoute(fastify: FastifyInstance, config: Config, tokenKey: string, deps: SignerDeps): void {
  const copies = new CopyCache();
  fastify.post<{ Body: CopyRequest & { progress?: boolean } }>(
    "/watermark",
    { schema: { body: COPY_BODY } },
    async (req, reply) => {
      const { body } = req;
      const { label } = checkToken(body, tokenKey);
      // The person cancelled, or closed the share sheet.
      const gone = new AbortController();
      reply.raw.on("close", () => {
        if (!reply.raw.writableFinished) gone.abort();
      });
      const getCopy = (onProgress?: (fraction: number) => void) =>
        copies.get(body, label, { signal: gone.signal, onProgress }, (work) =>
          makeCopy(body, label, deps, config, work),
        );
      if (!body.progress) {
        try {
          const { bytes, contentType, title } = await getCopy();
          return reply
            .type(contentType)
            .header("content-disposition", `attachment; filename="${title}"`)
            .send(bytes);
        } catch (e) {
          if (gone.signal.aborted) return reply.hijack();
          throw e;
        }
      }

      reply.hijack();
      const res = reply.raw;
      res.writeHead(200, { "content-type": STREAM_CONTENT_TYPE, "cache-control": "no-store" });
      const send = (event: object) => res.write(`${JSON.stringify(event)}\n`);
      let latest: object;
      const progress = (stage: object) => send((latest = { type: "progress", ...stage }));
      progress({ stage: "preparing" });
      const heartbeat = setInterval(() => send(latest), HEARTBEAT_MS);
      try {
        const { bytes, contentType } = await getCopy((fraction) => progress({ stage: "encoding", fraction }));
        send({ type: "ready", contentType, size: bytes.length });
        res.end(bytes);
      } catch (e) {
        if (!gone.signal.aborted) {
          if (e instanceof SignerError || e instanceof VerifyError) reportRefusal(e);
          else Sentry.captureException(e);
          req.log.error(e);
          send({ type: "error", error: "Processing failed" });
        }
        res.end();
      } finally {
        clearInterval(heartbeat);
      }
    },
  );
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
  // Before listening: Cloud Run may pause an instance that has no request, and a
  // request would then find this one timed out.
  await certificate.refresh();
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
