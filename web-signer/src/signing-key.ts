// The claim-signing key. Everything past this file sees only a certificate
// chain and a function that signs bytes, so the key can live anywhere: in Cloud
// KMS (kms.ts), or in a PEM file for local runs.

import { createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { readFile } from "node:fs/promises";

/** A P-256 private key. */
export interface Key {
  publicKey: KeyObject;
  /** ECDSA with SHA-256 over `data`, DER-encoded, as X.509 and Cloud KMS have it. */
  sign(data: Buffer): Promise<Buffer>;
}

/** What signs a manifest. */
export interface SigningKey {
  /** PEM certificates, leaf first, for a leaf valid now. Throws when there is none. */
  chain(): Promise<Buffer>;
  /** ES256 over `data`, as the raw r||s that COSE takes. */
  sign(data: Buffer): Promise<Buffer>;
}

export function signingKey(key: Key, chain: () => Promise<Buffer>): SigningKey {
  return { chain, sign: async (data) => derToRaw(await key.sign(data)) };
}

export async function pemKey(path: string): Promise<Key> {
  const key = createPrivateKey(await readFile(path));
  if (key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new Error("the signing key must be a P-256 key");
  }
  return { publicKey: createPublicKey(key), sign: async (data) => sign("sha256", data, key) };
}

const P256_BYTES = 32;

/** SEQUENCE { INTEGER r, INTEGER s } → r||s, each left-padded to the curve's size. */
export function derToRaw(der: Buffer): Buffer {
  const raw = Buffer.alloc(2 * P256_BYTES);
  // At most 72 bytes for P-256, so every length fits in one byte.
  if (der[0] !== 0x30 || der[1] !== der.length - 2) throw new Error("not a DER ECDSA signature");
  let at = 2;
  for (const half of [1, 2]) {
    if (der[at] !== 0x02) throw new Error("not a DER ECDSA signature");
    const end = at + 2 + der[at + 1]!;
    let int = der.subarray(at + 2, end);
    while (int.length > P256_BYTES && int[0] === 0) int = int.subarray(1);
    if (int.length > P256_BYTES || end > der.length) throw new Error("not a P-256 signature");
    int.copy(raw, half * P256_BYTES - int.length);
    at = end;
  }
  if (at !== der.length) throw new Error("not a DER ECDSA signature");
  return raw;
}
