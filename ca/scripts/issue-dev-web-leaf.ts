// Local dev: issues the web-signer's certificate from a development CA, through
// the same handler as production (issuer/web_leaf.ts). Nothing local can mint a
// Google ID token, so this stands in for Google with a throwaway key.
//
//   cd ca && deno run --allow-env --allow-net --allow-read --allow-write \
//     scripts/issue-dev-web-leaf.ts <csr.pem> <chain-out.pem>
//
// Env: the service key and URL of the local database, GCP_KMS_KEY_RESOURCE,
// GCP_KMS_SA_JSON, REALREEL_INTERMEDIATE_CERT_PEM and LEAF_CPL_RECORD_UUID_WEB.

import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import { defaultDeps } from "../register-signing-key/index.ts";
import {
  bytesToBase64,
  ctEqual,
  extractCSRSpkiDer,
  extractSpkiDer,
  parseCertFromPem,
  parseCSRFromPem,
} from "../_shared/attestation/pki.ts";
import { handleWebLeaf, WEB_LEAF_AUDIENCE } from "../issuer/web_leaf.ts";

const [csrPath, chainPath] = Deno.args;
if (!csrPath || !chainPath) {
  console.error("usage: issue-dev-web-leaf.ts <csr.pem> <chain-out.pem>");
  Deno.exit(2);
}

// The handler checks that the KMS key is the intermediate's, so an
// intermediate other than production's also rules out production's key.
const production = Deno.readTextFileSync(
  new URL(
    "../../verifier/trust-sources/realreel/realreel-claim-signing-ca.pem",
    import.meta.url,
  ),
);
const spkiOf = (pem: string) => extractSpkiDer(parseCertFromPem(pem));
if (ctEqual(spkiOf(defaultDeps.getIntermediatePem()), spkiOf(production))) {
  throw new Error("refusing to issue from the production CA");
}

const csrPem = Deno.readTextFileSync(csrPath);
const spki = extractCSRSpkiDer(parseCSRFromPem(csrPem));
const digest = await crypto.subtle.digest("SHA-256", spki as BufferSource);
const config = {
  serviceAccountId: "0",
  keyId: bytesToBase64(new Uint8Array(digest)),
};

const standIn = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(standIn.publicKey)), alg: "RS256" };
const token = await new SignJWT({}).setProtectedHeader({ alg: "RS256" })
  .setIssuer("https://accounts.google.com").setAudience(WEB_LEAF_AUDIENCE)
  .setSubject(config.serviceAccountId).setExpirationTime("5m")
  .sign(standIn.privateKey);

const response = await handleWebLeaf(
  new Request("http://localhost/web-leaf", {
    method: "POST",
    headers: { Authorization: `Bearer ${token}` },
    body: JSON.stringify({ csrPem }),
  }),
  config,
  { ...defaultDeps, googleKeys: createLocalJWKSet({ keys: [jwk] }) },
);
const body = await response.json();
if (!response.ok) throw new Error(`${response.status} ${body.error}`);
Deno.writeTextFileSync(chainPath, body.leafChainPEM);
console.log(`wrote ${chainPath}`);
