// Videos take longer than a caller can wait. `check-video` and `sign-video` add
// a job to the queue and answer 202. The queue sends the job to `/jobs/…` as one
// request, which stays open until the work is done and ends by writing one small
// result file, which the caller polls for.
//
//   check-video  { originalUrl, resultUrl, stillsUrl }
//          → { hasGps, width, height, duration, stills }
//   sign-video   { originalUrl, resultUrl, outputUrl, coverUrl, clip, rotation,
//                  cover, location, challenge }
//          → { width, height, duration, locationLabel }
//
// The queue repeats a job that gets no 2xx answer and may send one twice. So a
// refusal or an error is a result like any other, and only an instance that died
// or couldn't store the result leaves a job to be repeated.

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { LOCATION_LEVELS, type LocationLevel } from "@realreel/c2pa-trust-core";
import { VerifyError } from "@realreel/verifier/original";
import * as Sentry from "@sentry/node";
import type { FastifyBaseLogger, FastifyInstance } from "fastify";
import type { Config } from "./config.js";
import { SignerError } from "./errors.js";
import { describeUpload, reportRefusal } from "./observability.js";
import { CHALLENGE, ROTATION } from "./schemas.js";
import type { SignerDeps } from "./signer.js";
import {
  assertStillStored,
  parseStorageUrl,
  saveOriginal,
  storeOnce,
  type StorageObject,
} from "./storage.js";
import type { AddTask } from "./tasks.js";
import { checkVideo, signVideo, type VideoEdits, type VideoFile } from "./video.js";

/** From when a job is added, waiting included. The browser gives up at 15 minutes. */
const JOB_MS = 14 * 60_000;
/** A video that has brought down this many instances isn't opened again. */
const MAX_TRIES = 2;

const CHECK_VIDEO = {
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

const SIGN_VIDEO = {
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

interface Job {
  original: StorageObject;
  resultTo: StorageObject;
  /** For error reports. */
  options: object;
  /** Stores what it makes and returns what the result says. */
  work: (file: VideoFile, deps: SignerDeps, signal: AbortSignal) => Promise<object>;
}

function checkJob({ originalUrl, resultUrl, stillsUrl }: CheckVideoBody, config: Config): Job {
  const stillsTo = stillsUrl === null ? null : parseStorageUrl(stillsUrl, "report", config);
  return {
    original: parseStorageUrl(originalUrl, "video", config),
    resultTo: parseStorageUrl(resultUrl, "report", config),
    options: { stills: !!stillsTo },
    work: async (file, deps, signal) => {
      const checked = await checkVideo(file, !!stillsTo, deps, signal);
      if (!stillsTo || !checked.stills) return { ...checked, stills: null };
      const { sheet, ...stills } = checked.stills;
      await storeOnce(stillsTo, sheet, "image/jpeg", signal);
      return { ...checked, stills };
    },
  };
}

function signJob(body: SignVideoBody, config: Config): Job {
  const { originalUrl, resultUrl, outputUrl, coverUrl, location, challenge, ...edits } = body;
  const original = parseStorageUrl(originalUrl, "video", config);
  const output = parseStorageUrl(outputUrl, "output", config);
  const coverTo = parseStorageUrl(coverUrl, "output", config);
  return {
    original,
    resultTo: parseStorageUrl(resultUrl, "report", config),
    options: { output: output.path, ...edits, location },
    work: async (file, deps, signal) => {
      const { mp4, cover, ...signed } = await signVideo(
        { original: file, outputTitle: basename(output.path), edits, location, challenge },
        deps,
        signal,
      );
      // Nothing of a video the person has removed may reach the public bucket.
      await assertStillStored(original, signal);
      await storeOnce(coverTo, cover, "image/jpeg", signal);
      await storeOnce(output, mp4, "video/mp4", signal);
      return signed;
    },
  };
}

type Body = Record<string, unknown>;

/** `read` gets a body that fits `schema`, and throws on a URL that isn't allowed. */
const ROUTES = {
  "check-video": { schema: CHECK_VIDEO, read: checkJob as (body: object, config: Config) => Job },
  "sign-video": { schema: SIGN_VIDEO, read: signJob as (body: object, config: Config) => Job },
};

/** The routes that take a job, for the edge function. */
export function acceptVideoJobs(fastify: FastifyInstance, config: Config, addTask: AddTask): void {
  for (const [route, { schema, read }] of Object.entries(ROUTES)) {
    fastify.post<{ Body: Body }>(`/${route}`, { schema: { body: schema } }, async (req, reply) => {
      // Here only to refuse a bad request while the caller can still hear it.
      read(req.body, config);
      await addTask(route, { ...req.body, deadline: Date.now() + JOB_MS });
      return reply.status(202).send({});
    });
  }
}

/** The routes that do a job, for the queue. */
export function runVideoJobs(fastify: FastifyInstance, config: Config, deps: SignerDeps): void {
  for (const [route, { schema, read }] of Object.entries(ROUTES)) {
    const body = {
      ...schema,
      required: [...schema.required, "deadline"],
      properties: { ...schema.properties, deadline: { type: "integer" } },
    };
    fastify.post<{ Body: { deadline: number } }>(`/jobs/${route}`, { schema: { body } }, async (req) => {
      const { deadline, ...request } = req.body;
      const retries = Number(req.headers["x-cloudtasks-taskretrycount"] ?? 0);
      await run(read(request, config), { deadline, retries, log: req.log }, config, deps);
      return {};
    });
  }
}

/** `retryable`: the same request may succeed another time. */
type JobResult =
  | ({ ok: true } & object)
  | { ok: false; errorCode: string; detail?: string; retryable: boolean };

const UNAVAILABLE: JobResult = { ok: false, errorCode: "SIGNER_UNAVAILABLE", retryable: true };

async function run(
  { original, resultTo, options, work }: Job,
  { deadline, retries, log }: { deadline: number; retries: number; log: FastifyBaseLogger },
  config: Config,
  deps: SignerDeps,
): Promise<void> {
  describeUpload(original, options);
  const left = deadline - Date.now();
  let result: JobResult;
  if (retries >= MAX_TRIES || left <= 0) {
    const reason = left <= 0 ? "expired" : "crashed";
    Sentry.captureMessage("video_job_skipped", { level: "error", tags: { reason } });
    log.error({ reason, retries }, "job skipped");
    result = UNAVAILABLE;
  } else {
    const signal = AbortSignal.timeout(left);
    result = await withOriginal(original, config.maxVideoBytes, signal, (file) =>
      work(file, deps, signal),
    ).then(
      (value) => ({ ok: true, ...value }),
      (e: unknown) => failure(e, log),
    );
  }
  await storeResult(resultTo, result);
}

/** Downloads the original to its own folder, deleted when `work` is done. */
async function withOriginal<T>(
  original: StorageObject,
  maxBytes: number,
  signal: AbortSignal,
  work: (file: VideoFile) => Promise<T>,
): Promise<T> {
  const dir = await mkdtemp(join(tmpdir(), "web-signer-"));
  try {
    const path = join(dir, "original");
    await saveOriginal(original, maxBytes, path, signal);
    const title = basename(original.path);
    const mimeType = title.endsWith(".mov") ? "video/quicktime" : "video/mp4";
    return await work({ path, mimeType, title });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

function failure(e: unknown, log: FastifyBaseLogger): JobResult {
  if (!(e instanceof SignerError || e instanceof VerifyError)) {
    Sentry.captureException(e);
    log.error(e);
    return UNAVAILABLE;
  }
  const { code: errorCode, detail } = e;
  log.warn({ errorCode, detail }, "refused");
  return { ok: false, errorCode, detail, retryable: reportRefusal(e) >= 500 };
}

/** Throws when every try fails, and the queue repeats the job. */
async function storeResult(resultTo: StorageObject, result: JobResult): Promise<void> {
  const body = Buffer.from(JSON.stringify(result));
  for (let attempt = 1; ; attempt++) {
    try {
      return await storeOnce(resultTo, body, "application/json");
    } catch (e) {
      if (attempt === 3) throw e;
    }
  }
}
