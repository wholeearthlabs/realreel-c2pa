// The web-signer's certificate (CN=RealReel Web), which signs uploads made on
// the website. The web-signer asks for its current leaf when it starts and as
// the leaf nears expiry. It proves who it is with its service account's
// Google-signed ID token, and can only ever get a certificate for the one key
// configured here.

import { createRemoteJWKSet, jwtVerify } from "jose";
import type { JWTVerifyGetKey } from "jose";
import {
  assuranceLevelFor,
  bytesToBase64,
  extractCSRSpkiDer,
  issueLeafChainFromCSR,
  leafValidityDays,
  parseCSRFromPem,
  resolveLeafProfile,
  verifyCSRSignature,
} from "../_shared/attestation/pki.ts";
import type { RegisterDeps } from "../register-signing-key/index.ts";

const GOOGLE_ISSUER = "https://accounts.google.com";
/** The audience the web-signer requests its ID token for. */
export const WEB_LEAF_AUDIENCE = "realreel-ca-issuer";

export interface WebLeafConfig {
  /** Unique ID of the web-signer's service account: its ID token's `sub`. */
  serviceAccountId: string;
  /** base64(SHA-256(SubjectPublicKeyInfo DER)) of the web-signer's key. */
  keyId: string;
}

/** Null when nothing is configured, so a deployment without a web-signer has no
 * such route. Throws on a partial or malformed configuration. */
export function webLeafConfigFromEnv(): WebLeafConfig | null {
  const serviceAccountId = Deno.env.get("WEB_SIGNER_SERVICE_ACCOUNT_ID") ?? "";
  const keyId = Deno.env.get("WEB_SIGNER_KEY_ID") ?? "";
  if (
    !serviceAccountId && !keyId && !Deno.env.get("LEAF_CPL_RECORD_UUID_WEB")
  ) {
    return null;
  }
  if (!/^\d+$/.test(serviceAccountId)) {
    throw new Error(
      "WEB_SIGNER_SERVICE_ACCOUNT_ID must be the service account's numeric unique ID",
    );
  }
  if (!/^[A-Za-z0-9+/]{43}=$/.test(keyId)) {
    throw new Error(
      "WEB_SIGNER_KEY_ID must be the base64 SHA-256 of the key's SubjectPublicKeyInfo",
    );
  }
  resolveLeafProfile("web", assuranceLevelFor("web"));
  return { serviceAccountId, keyId };
}

export type WebLeafDeps =
  & Pick<
    RegisterDeps,
    | "makeServiceRoleClient"
    | "loadKmsCredentials"
    | "kmsSignDigest"
    | "getIntermediatePem"
    | "ensureIntermediateMatchesKms"
  >
  & { googleKeys: JWTVerifyGetKey };

/** Google's ID-token signing keys, fetched on first use and cached. */
export const googleKeys = createRemoteJWKSet(
  new URL("https://www.googleapis.com/oauth2/v3/certs"),
);

interface LedgerRow {
  leaf_cert_pem: string;
  issued_at: string;
  expires_at: string;
  revoked_at: string | null;
  superseded_at: string | null;
}

/** POST { csrPem } → 200 { leafChainPEM }, leaf first. */
export async function handleWebLeaf(
  req: Request,
  config: WebLeafConfig,
  deps: WebLeafDeps,
): Promise<Response> {
  if (req.method !== "POST") return refuse(405, "Method not allowed");

  const token = req.headers.get("Authorization")?.match(/^Bearer (.+)$/)?.[1];
  try {
    await jwtVerify(token ?? "", deps.googleKeys, {
      algorithms: ["RS256"],
      issuer: GOOGLE_ISSUER,
      audience: WEB_LEAF_AUDIENCE,
      subject: config.serviceAccountId,
      requiredClaims: ["exp"],
    });
  } catch (e) {
    console.warn("[web-leaf] caller rejected:", (e as Error).message);
    return refuse(401, "Unauthorized");
  }

  let csr;
  try {
    const { csrPem } = await req.json();
    csr = parseCSRFromPem(csrPem);
    await verifyCSRSignature(csr);
  } catch (e) {
    console.warn("[web-leaf] CSR rejected:", (e as Error).message);
    return refuse(400, "Invalid CSR");
  }
  const spki = extractCSRSpkiDer(csr);
  const digest = await crypto.subtle.digest("SHA-256", spki as BufferSource);
  if (bytesToBase64(new Uint8Array(digest)) !== config.keyId) {
    console.error("[web-leaf] CSR is for a key other than the configured one");
    return refuse(403, "Key not allowed");
  }

  try {
    const supabase = deps.makeServiceRoleClient();
    const { data, error } = await supabase
      .from("issued_certificates")
      .select(
        "leaf_cert_pem, issued_at, expires_at, revoked_at, superseded_at",
      )
      .eq("platform", "web")
      .eq("key_id", config.keyId)
      .order("expires_at", { ascending: false });
    if (error) throw new Error(`ledger read failed: ${error.message}`);
    const ledger = data as LedgerRow[];

    // Revoking a web leaf retires its key.
    if (ledger.some((row) => row.revoked_at !== null)) {
      console.error("[web-leaf] refused: a certificate of this key is revoked");
      return refuse(403, "Key revoked");
    }
    // Marking a leaf superseded replaces it early and leaves it valid.
    const current = ledger.find((row) => row.superseded_at === null);
    if (current && !renewalDue(current)) {
      return Response.json({ leafChainPEM: current.leaf_cert_pem });
    }

    const kms = await deps.loadKmsCredentials();
    const intermediatePem = deps.getIntermediatePem();
    await deps.ensureIntermediateMatchesKms(kms, intermediatePem);
    const assuranceLevel = assuranceLevelFor("web");
    const issued = await issueLeafChainFromCSR(csr, {
      intermediatePem,
      validityDays: leafValidityDays(assuranceLevel),
      signer: (tbsDigest) => deps.kmsSignDigest(tbsDigest, kms, "sha384"),
      profile: resolveLeafProfile("web", assuranceLevel),
    });

    // Recorded before it is handed out: the verifier and the OCSP responder
    // know only the certificates in the ledger.
    const recorded = await supabase.rpc("record_web_certificate", {
      p_cert_serial_number: issued.serialDecimal,
      p_cert_chain_pem: issued.pem,
      p_key_id: config.keyId,
      p_expires_at: issued.notAfter.toISOString(),
    });
    if (recorded.error) {
      throw new Error(`ledger write failed: ${recorded.error.message}`);
    }
    console.log(`[web-leaf] issued serial=${issued.serialDecimal}`);
    return Response.json({ leafChainPEM: issued.pem });
  } catch (e) {
    console.error("[web-leaf] issuance failed:", e);
    return refuse(500, "Issuance failed");
  }
}

/** Past two thirds of its life. */
function renewalDue(row: LedgerRow): boolean {
  const issuedAt = Date.parse(row.issued_at);
  const life = Date.parse(row.expires_at) - issuedAt;
  return Date.now() >= issuedAt + (life * 2) / 3;
}

function refuse(status: number, error: string): Response {
  return Response.json({ error }, { status });
}
