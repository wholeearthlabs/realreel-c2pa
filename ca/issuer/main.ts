// Certificate issuance as a Cloud Run service. Runs register-signing-key's
// handler unchanged, with Cloud KMS reached as the runtime service account
// through the metadata server, so no exportable credential can sign with the
// Claim Signing CA key. The application backend's register-signing-key
// function relays enrollment requests here; see README.md.
//
// It also issues the web-signer's certificate (web_leaf.ts), which the
// web-signer requests directly.
//
// Env: ISSUER_RELAY_SECRET (required) and PORT, plus everything the handlers
// read, listed in README.md.

import {
  androidMinAppVersionCodeFromEnv,
  androidSigningCertDigestsFromEnv,
  defaultDeps,
  handleRegister,
} from "../register-signing-key/index.ts";
import type { RegisterDeps } from "../register-signing-key/index.ts";
import { resolveServiceKey } from "../_shared/auth.ts";
import { resolveLeafProfile } from "../_shared/attestation/pki.ts";
import { loadKmsCredentials } from "../_shared/kms.ts";
import { relayAuthorized } from "../../ocsp-leaf/relay-auth.ts";
import { enforceRateLimit } from "./rate_limit.ts";
import { googleKeys, handleWebLeaf, webLeafConfigFromEnv } from "./web_leaf.ts";

const relaySecret = Deno.env.get("ISSUER_RELAY_SECRET") ?? "";
// relayAuthorized() trims the expected value, so a whitespace-only secret would
// match a blank header. Refuse to start instead.
if (relaySecret.trim() === "") {
  throw new Error("ISSUER_RELAY_SECRET is required");
}

// Refuse to start on missing or malformed config. A revision that can't start
// never takes traffic, so a bad deploy leaves the previous one serving instead
// of failing enrollments. The calls below throw on what the handler would
// otherwise reject per request.
for (
  const name of ["SUPABASE_URL", "SUPABASE_ANON_KEY", "GCP_KMS_KEY_RESOURCE"]
) {
  if (!Deno.env.get(name)) throw new Error(`${name} is required`);
}
if (!resolveServiceKey()) {
  throw new Error(
    "SUPABASE_SECRET_KEYS or SUPABASE_SERVICE_ROLE_KEY is required",
  );
}
resolveLeafProfile("ios", "AL1");
resolveLeafProfile("android", "AL2");
androidSigningCertDigestsFromEnv();
androidMinAppVersionCodeFromEnv();
const webLeafConfig = webLeafConfigFromEnv();

// The production Claim Signing CA is baked into the image. A run against
// another CA sets REALREEL_INTERMEDIATE_CERT_PEM. Either way the handler checks
// it against the KMS public key before the first signature.
const intermediatePem = Deno.env.get("REALREEL_INTERMEDIATE_CERT_PEM") ||
  Deno.readTextFileSync(
    new URL(
      "../../verifier/trust-sources/realreel/realreel-claim-signing-ca.pem",
      import.meta.url,
    ),
  );

const deps: RegisterDeps = {
  ...defaultDeps,
  enforceRateLimit,
  getIntermediatePem: () => intermediatePem,
};

const port = Number(Deno.env.get("PORT") ?? "8080");
Deno.serve({ port }, async (req) => {
  const { pathname } = new URL(req.url);

  // Liveness only. Cloud Run's frontend answers /healthz itself.
  if (req.method === "GET" && pathname === "/health") {
    return new Response("ok");
  }
  // Authenticated by the web-signer's own identity, not the relay's secret.
  if (webLeafConfig && pathname === "/web-leaf") {
    return handleWebLeaf(req, webLeafConfig, { ...deps, googleKeys });
  }
  if (!relayAuthorized(req, relaySecret)) {
    return new Response("forbidden", { status: 403 });
  }

  // Proves the runtime identity can reach KMS and that the KMS key matches the
  // intermediate, without signing anything. Shares the handler's per-instance
  // cache, so a passing probe costs the next enrollment nothing.
  if (req.method === "GET" && pathname === "/health/kms") {
    try {
      await deps.ensureIntermediateMatchesKms(
        await loadKmsCredentials(),
        intermediatePem,
      );
      return new Response("ready");
    } catch (e) {
      console.error("[issuer] KMS readiness check failed:", e);
      return new Response("kms unavailable", { status: 503 });
    }
  }

  return handleRegister(req, deps);
});
