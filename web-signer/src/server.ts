// POST /check and POST /sign, called only by RealReel edge functions.
//
//   check  { originalUrl }
//          → { ok: true, hasGps, width, height } or { ok: false, reason, detail }
//   sign   { originalUrl, outputUrl, rotation, mirrored, location, challenge }
//          → { outputPath, width, height, locationLabel }
//
// Errors are { errorCode, detail }: 400 for a bad request, 401, 422 for a photo
// this service won't sign, 502 when storage fails, 503 when a camera vendor's
// revocation service does, 500 otherwise.

import { timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { LOCATION_LEVELS, type LocationLevel } from "@realreel/c2pa-trust-core";
import { loadTrustConfig, VerifyError, VerifyErrorCode } from "@realreel/verifier/original";
import * as Sentry from "@sentry/node";
import Fastify, { type FastifyError, type FastifyInstance } from "fastify";
import { loadConfig, type Config } from "./config.js";
import { SignerError } from "./errors.js";
import { initObservability } from "./observability.js";
import type { PhotoEdits } from "./photo.js";
import { checkPhoto, signPhoto, type SignerDeps } from "./signer.js";
import { loadPemSigningKey } from "./signing-key.js";
import {
  downloadOriginal,
  parseStorageUrl,
  uploadOutput,
  type StorageObject,
} from "./storage.js";

const CHECK_BODY = {
  type: "object",
  required: ["originalUrl"],
  additionalProperties: false,
  properties: { originalUrl: { type: "string" } },
};

const SIGN_BODY = {
  type: "object",
  required: ["originalUrl", "outputUrl", "rotation", "mirrored", "location", "challenge"],
  additionalProperties: false,
  properties: {
    originalUrl: { type: "string" },
    outputUrl: { type: "string" },
    rotation: { enum: [0, 90, 180, 270] },
    mirrored: { type: "boolean" },
    location: { enum: LOCATION_LEVELS },
    challenge: { type: "string", pattern: "^[A-Za-z0-9+/=_-]{16,128}$" },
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

  /** Downloads the original and describes the request on any Sentry event. */
  async function receiveOriginal(original: StorageObject, options: object = {}): Promise<Buffer> {
    const upload = { original: original.path, ...options };
    Sentry.setUser({ id: original.path.split("/")[0] });
    Sentry.setContext("upload", upload);
    const bytes = await downloadOriginal(original, config.maxOriginalBytes);
    Sentry.setContext("upload", { ...upload, bytes: bytes.length });
    return bytes;
  }

  fastify.post<{ Body: { originalUrl: string } }>(
    "/check",
    { schema: { body: CHECK_BODY } },
    async (req) => {
      const original = parseStorageUrl(req.body.originalUrl, "original", config);
      return checkPhoto(await receiveOriginal(original), deps.trustConfig);
    },
  );

  fastify.post<{ Body: SignBody }>("/sign", { schema: { body: SIGN_BODY } }, async (req) => {
    const { originalUrl, outputUrl, rotation, mirrored, location, challenge } = req.body;
    const original = parseStorageUrl(originalUrl, "original", config);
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
    await uploadOutput(output, jpeg);
    return { outputPath: output.path, ...signed };
  });

  fastify.setErrorHandler((err: FastifyError | SignerError | VerifyError, _req, reply) => {
    if (err instanceof SignerError || err instanceof VerifyError) {
      const { code: errorCode, detail } = err;
      const status = refusalStatus(err);
      const category = err instanceof VerifyError ? err.category : undefined;
      Sentry.captureMessage(`sign_error.${errorCode}`, {
        level: status >= 500 ? "warning" : "info",
        tags: { error_code: errorCode, ...(category ? { category } : {}) },
        extra: { detail },
      });
      reply.log.warn({ errorCode, detail, category }, "refused");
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

function refusalStatus(err: SignerError | VerifyError): number {
  if (err instanceof SignerError) return err.status;
  return err.code === VerifyErrorCode.VERIFIER_UNAVAILABLE ? 503 : 422;
}

async function main(): Promise<void> {
  const config = loadConfig();
  initObservability(config);
  const { version } = JSON.parse(
    readFileSync(new URL("../package.json", import.meta.url), "utf8"),
  ) as { version: string };
  const fastify = buildServer(config, {
    trustConfig: await loadTrustConfig(config.trustSourcesPath, config),
    networkRevocation: config.networkRevocation,
    key: await loadPemSigningKey(config.signingCertChainPath, config.signingKeyPath),
    geocodingApiKey: config.geocodingApiKey,
    version,
  });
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
