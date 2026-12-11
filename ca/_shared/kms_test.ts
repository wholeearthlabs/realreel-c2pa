// The credential-mode switch decides whether any key material is involved in
// signing, so both sides are pinned: without GCP_KMS_SA_JSON the token must
// come from the metadata server, and with it the metadata server must never
// be asked.

import { assertEquals } from "std/assert/mod.ts";
import { kmsSignDigest, loadKmsCredentials } from "./kms.ts";

const RESOURCE =
  "projects/p/locations/us/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1";
const SIGNATURE = new Uint8Array([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 1]);

async function signWithStubbedFetch(
  saJson: string | undefined,
): Promise<{ hosts: string[]; headers: Headers[]; sig: Uint8Array }> {
  const hosts: string[] = [];
  const headers: Headers[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    hosts.push(url.host);
    headers.push(new Headers(init?.headers));
    const body = url.host === "cloudkms.googleapis.com"
      ? { signature: btoa(String.fromCharCode(...SIGNATURE)) }
      : { access_token: `token-from-${url.host}`, expires_in: 3600 };
    return Promise.resolve(Response.json(body));
  };
  Deno.env.set("GCP_KMS_KEY_RESOURCE", RESOURCE);
  if (saJson) Deno.env.set("GCP_KMS_SA_JSON", saJson);
  else Deno.env.delete("GCP_KMS_SA_JSON");
  try {
    const creds = await loadKmsCredentials();
    const sig = await kmsSignDigest(new Uint8Array(48), creds, "sha384");
    return { hosts, headers, sig };
  } finally {
    globalThis.fetch = realFetch;
    Deno.env.delete("GCP_KMS_SA_JSON");
    Deno.env.delete("GCP_KMS_KEY_RESOURCE");
  }
}

Deno.test("kms: without GCP_KMS_SA_JSON, the token comes from the metadata server", async () => {
  const { hosts, headers, sig } = await signWithStubbedFetch(undefined);
  assertEquals(hosts, ["metadata.google.internal", "cloudkms.googleapis.com"]);
  assertEquals(headers[0].get("Metadata-Flavor"), "Google");
  assertEquals(
    headers[1].get("authorization"),
    "Bearer token-from-metadata.google.internal",
  );
  assertEquals(sig, SIGNATURE);
});

Deno.test("kms: with GCP_KMS_SA_JSON, the metadata server is never asked", async () => {
  const { privateKey } = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", privateKey),
  );
  const pem = `-----BEGIN PRIVATE KEY-----\n${
    btoa(String.fromCharCode(...pkcs8))
  }\n-----END PRIVATE KEY-----\n`;
  const saJson = JSON.stringify({
    client_email: "sa@p.iam.gserviceaccount.com",
    private_key: pem,
  });

  const { hosts, headers } = await signWithStubbedFetch(saJson);
  assertEquals(hosts, ["oauth2.googleapis.com", "cloudkms.googleapis.com"]);
  assertEquals(
    headers[1].get("authorization"),
    "Bearer token-from-oauth2.googleapis.com",
  );
});
