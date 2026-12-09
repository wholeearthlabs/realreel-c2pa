// Checks a responder's DER ecdsa-with-SHA384 signature against a raw P-384
// public point. Used by the refresh tool's self-verify and the leaf
// responder's startup key check; the Worker never verifies, so it never
// imports this (and never bundles @noble/curves).
//
// lowS: false because Cloud KMS does not normalize S: a high-S signature is
// valid ECDSA and must verify.

import { p384 } from "@noble/curves/nist.js";
import { toArrayBuffer } from "./ocsp.ts";

export async function verifyP384Signature(
  signatureDer: Uint8Array,
  signed: Uint8Array,
  publicKeyBits: Uint8Array,
): Promise<boolean> {
  const digest = new Uint8Array(
    await crypto.subtle.digest("SHA-384", toArrayBuffer(signed)),
  );
  try {
    const sig = p384.Signature.fromBytes(signatureDer, "der").toBytes(
      "compact",
    );
    return p384.verify(sig, digest, publicKeyBits, {
      lowS: false,
      prehash: false,
    });
  } catch {
    // Malformed DER or a point that isn't on P-384: not a valid signature.
    return false;
  }
}
