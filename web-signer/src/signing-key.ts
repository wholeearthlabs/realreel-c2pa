// The claim-signing key. Everything past this file sees only a certificate
// chain and a function that signs bytes, so the key can live anywhere.

import { createPrivateKey, sign, X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";

export interface SigningKey {
  /** PEM certificates, leaf first. */
  chainPem: Buffer;
  /** ES256 over `data`, as the raw r||s that COSE takes. */
  sign(data: Buffer): Promise<Buffer>;
}

export async function loadPemSigningKey(
  certChainPath: string,
  keyPath: string,
): Promise<SigningKey> {
  const chainPem = await readFile(certChainPath);
  const key = createPrivateKey(await readFile(keyPath));
  if (key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new Error("the signing key must be a P-256 key");
  }
  // Reads the first certificate.
  if (!new X509Certificate(chainPem).checkPrivateKey(key)) {
    throw new Error("the first certificate in the chain is not for the signing key");
  }
  return {
    chainPem,
    sign: async (data) => sign("sha256", data, { key, dsaEncoding: "ieee-p1363" }),
  };
}
