// Not imported by the Worker, so it doesn't bundle @noble/curves.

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
      lowS: false, // Cloud KMS doesn't normalize S
      prehash: false,
    });
  } catch {
    return false;
  }
}
