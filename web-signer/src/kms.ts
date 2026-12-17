// The claim-signing key in Cloud KMS, which never leaves it. Reached over REST
// as this service's own account.

import { createHash, createPublicKey, verify } from "node:crypto";
import type { GoogleIdentity } from "./google.js";
import type { Key } from "./signing-key.js";

export const KMS_API = "https://cloudkms.googleapis.com/v1";
const ALGORITHM = "EC_SIGN_P256_SHA256";
const TIMEOUT_MS = 10_000;

/** `version` is projects/…/cryptoKeys/…/cryptoKeyVersions/<n>. */
export async function kmsKey(version: string, google: GoogleIdentity, api = KMS_API): Promise<Key> {
  const call = async <T>(path: string, body?: object): Promise<T> => {
    const response = await fetch(`${api}/${version}${path}`, {
      method: body ? "POST" : "GET",
      headers: {
        authorization: `Bearer ${await google.accessToken()}`,
        ...(body ? { "content-type": "application/json" } : {}),
      },
      body: body && JSON.stringify(body),
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    if (!response.ok) {
      throw new Error(`Cloud KMS returned ${response.status}: ${(await response.text()).slice(0, 500)}`);
    }
    return (await response.json()) as T;
  };

  const { pem, algorithm } = await call<{ pem: string; algorithm: string }>("/publicKey");
  if (algorithm !== ALGORITHM) throw new Error(`the KMS key is ${algorithm}, not ${ALGORITHM}`);
  const publicKey = createPublicKey(pem);
  return {
    publicKey,
    async sign(data) {
      const digest = createHash("sha256").update(data).digest("base64");
      const { signature } = await call<{ signature: string }>(":asymmetricSign", {
        digest: { sha256: digest },
      });
      const der = Buffer.from(signature, "base64");
      // Covers what KMS's CRC32C fields would, and that it was this key.
      if (!verify("sha256", data, { key: publicKey, dsaEncoding: "der" }, der)) {
        throw new Error("Cloud KMS returned a signature that does not verify");
      }
      return der;
    },
  };
}
