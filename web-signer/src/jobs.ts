// Video work outlives the request that asked for it. Jobs run one at a time,
// because each can hold a 5 GB original, and each ends by writing one small
// result file, which the caller polls for.

import { VerifyError } from "@realreel/verifier/original";
import * as Sentry from "@sentry/node";
import { SignerError } from "./errors.js";
import { reportRefusal } from "./observability.js";
import { uploadOutput, type StorageObject } from "./storage.js";

/** `retryable`: the same request may succeed another time. */
export type JobResult =
  | ({ ok: true } & object)
  | { ok: false; errorCode: string; detail?: string; retryable: boolean };

const STOPPED: JobResult = { ok: false, errorCode: "SIGNER_UNAVAILABLE", retryable: true };

export class JobQueue {
  readonly #waiting = new Set<StorageObject>();
  #last: Promise<unknown> = Promise.resolve();

  /** Queues `work`, whose result is written to `resultTo`. */
  add(resultTo: StorageObject, work: () => Promise<object>): void {
    this.#waiting.add(resultTo);
    this.#last = this.#last.then(async () => {
      const result = await work().then((value) => ({ ok: true, ...value }) as JobResult, failure);
      await this.#finish(resultTo, result);
    });
  }

  /** Reports every unfinished job as stopped, for a shutdown. */
  async stop(): Promise<void> {
    await Promise.all([...this.#waiting].map((resultTo) => this.#finish(resultTo, STOPPED)));
  }

  /** Resolves once the queue is empty. */
  idle(): Promise<unknown> {
    return this.#last;
  }

  async #finish(resultTo: StorageObject, result: JobResult): Promise<void> {
    if (!this.#waiting.delete(resultTo)) return;
    const body = Buffer.from(JSON.stringify(result));
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        return await uploadOutput(resultTo, body, "application/json");
      } catch (e) {
        // Out of tries, the caller's own timeout reports it.
        if (attempt === 3) Sentry.captureException(e, { tags: { stage: "job_result" } });
      }
    }
  }
}

function failure(e: unknown): JobResult {
  if (!(e instanceof SignerError || e instanceof VerifyError)) {
    Sentry.captureException(e);
    console.error(e);
    return STOPPED;
  }
  return { ok: false, errorCode: e.code, detail: e.detail, retryable: reportRefusal(e) >= 500 };
}
