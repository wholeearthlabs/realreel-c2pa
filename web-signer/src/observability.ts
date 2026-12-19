import * as Sentry from "@sentry/node";
import { VerifyError, VerifyErrorCode } from "@realreel/verifier/original";
import type { Config } from "./config.js";
import { SignerError } from "./errors.js";
import { GEOCODER_URL } from "./place-label.js";
import type { StorageObject } from "./storage.js";

export function initObservability(config: Config): void {
  if (!config.sentryDsn) return;
  Sentry.init({
    dsn: config.sentryDsn,
    environment: config.isProduction ? "production" : "development",
    integrations: (defaults) => [
      // Dedupe drops a message equal to the last one, which here is the next
      // upload refused for the same reason.
      ...defaults.filter(({ name }) => name !== "Dedupe"),
      // Sentry's Fastify hook runs before the error handler sets a status, so
      // without this every refusal is also reported as an unhandled exception.
      Sentry.fastifyIntegration({
        shouldHandleError: (e) => !(e instanceof SignerError || e instanceof VerifyError),
      }),
      // The geocoder's URL holds the photo's exact coordinates.
      Sentry.nativeNodeFetchIntegration({
        ignoreOutgoingRequests: (url) => url.startsWith(GEOCODER_URL),
      }),
    ],
    // All on by default. describeUpload attaches the request fields worth having.
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
    },
    // A stack trace would group the messages by call site instead of by text.
    attachStacktrace: false,
    tracesSampleRate: 0,
  });
}

/** Describes the upload on any later event of this request. */
export function describeUpload({ path }: StorageObject, options: object): void {
  Sentry.setUser({ id: path.split("/")[0] });
  Sentry.setContext("upload", { original: path, ...options });
}

/** Reports a refusal and returns its HTTP status. */
export function reportRefusal(e: SignerError | VerifyError): number {
  const status =
    e instanceof SignerError ? e.status : e.code === VerifyErrorCode.VERIFIER_UNAVAILABLE ? 503 : 422;
  const category = e instanceof VerifyError ? e.category : undefined;
  Sentry.captureMessage(`sign_error.${e.code}`, {
    level: status >= 500 ? "warning" : "info",
    tags: { error_code: e.code, ...(category ? { category } : {}) },
    extra: { detail: e.detail },
  });
  return status;
}
