import * as Sentry from "@sentry/node";
import { VerifyError } from "@realreel/verifier/original";
import type { Config } from "./config.js";
import { SignerError } from "./errors.js";
import { GEOCODER_URL } from "./place-label.js";

export function initObservability(config: Config): void {
  if (!config.sentryDsn) return;
  Sentry.init({
    dsn: config.sentryDsn,
    environment: config.isProduction ? "production" : "development",
    integrations: [
      // Sentry's Fastify hook runs before the error handler sets a status, so
      // without this every refusal is also reported as an unhandled exception.
      Sentry.fastifyIntegration({
        shouldHandleError: (e) => !(e instanceof SignerError || e instanceof VerifyError),
      }),
      // server.ts attaches the request fields worth having.
      Sentry.requestDataIntegration({ include: { cookies: false, data: false, headers: false } }),
      // The geocoder's URL holds the photo's exact coordinates.
      Sentry.nativeNodeFetchIntegration({
        ignoreOutgoingRequests: (url) => url.startsWith(GEOCODER_URL),
      }),
    ],
    tracesSampleRate: 0,
  });
}
