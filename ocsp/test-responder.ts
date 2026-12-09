// Test-only: a throwaway responder (key + self-signed cert) so tests sign with
// the key the embedded cert actually certifies, the way production does. The
// real responder keys live in Cloud KMS. P-256 exists only to prove it is
// refused.

import * as pkijs from "pkijs";
import * as asn1js from "asn1js";
import { p256, p384 } from "@noble/curves/nist.js";
import { toArrayBuffer } from "./ocsp.ts";

const CURVE_OID = { "P-256": "1.2.840.10045.3.1.7", "P-384": "1.3.132.0.34" };
const OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1";
const OID_ECDSA_WITH_SHA384 = "1.2.840.10045.4.3.3";

export interface TestResponder {
  pem: string;
  /** Raw uncompressed public point, as in the cert's subjectPublicKey. */
  keyBits: Uint8Array;
  /** DER ecdsa-with-SHA384 over `tbs` with this responder's key. */
  signTbs: (tbs: Uint8Array) => Promise<Uint8Array>;
  /** Same, forced high-S (KMS doesn't normalize S). */
  signTbsHighS: (tbs: Uint8Array) => Promise<Uint8Array>;
}

export async function makeTestResponder(
  cn: string,
  curveName: "P-256" | "P-384" = "P-384",
): Promise<TestResponder> {
  const curve = curveName === "P-384" ? p384 : p256;
  const priv = curve.utils.randomSecretKey();
  const keyBits = curve.getPublicKey(priv, false);

  const sha384 = async (data: Uint8Array) =>
    new Uint8Array(await crypto.subtle.digest("SHA-384", toArrayBuffer(data)));
  const signTbs = async (tbs: Uint8Array) =>
    curve.sign(await sha384(tbs), priv, { prehash: false, format: "der" });
  const signTbsHighS = async (tbs: Uint8Array) => {
    const sig = curve.Signature.fromBytes(await signTbs(tbs), "der");
    const high = sig.hasHighS()
      ? sig
      : new curve.Signature(sig.r, curve.Point.Fn.ORDER - sig.s);
    return high.toBytes("der");
  };

  const name = new pkijs.RelativeDistinguishedNames({
    typesAndValues: [
      new pkijs.AttributeTypeAndValue({
        type: "2.5.4.3",
        value: new asn1js.Utf8String({ value: cn }),
      }),
    ],
  });
  const spki = new asn1js.Sequence({
    value: [
      new asn1js.Sequence({
        value: [
          new asn1js.ObjectIdentifier({ value: OID_EC_PUBLIC_KEY }),
          new asn1js.ObjectIdentifier({ value: CURVE_OID[curveName] }),
        ],
      }),
      new asn1js.BitString({ valueHex: toArrayBuffer(keyBits) }),
    ],
  });

  const cert = new pkijs.Certificate();
  cert.version = 2;
  cert.serialNumber = new asn1js.Integer({ value: 1 });
  cert.issuer = name;
  cert.subject = name;
  cert.notBefore = new pkijs.Time({ value: new Date("2026-01-01T00:00:00Z") });
  cert.notAfter = new pkijs.Time({ value: new Date("2027-01-01T00:00:00Z") });
  cert.subjectPublicKeyInfo = new pkijs.PublicKeyInfo({
    schema: asn1js.fromBER(spki.toBER(false)).result,
  });
  const sigAlg = new pkijs.AlgorithmIdentifier({
    algorithmId: OID_ECDSA_WITH_SHA384,
  });
  cert.signature = sigAlg;
  cert.signatureAlgorithm = sigAlg;

  const tbs = new Uint8Array(cert.encodeTBS().toBER(false));
  cert.tbsView = tbs;
  cert.signatureValue = new asn1js.BitString({
    valueHex: toArrayBuffer(await signTbs(tbs)),
  });
  const der = new Uint8Array(cert.toSchema(false).toBER(false));
  let bin = "";
  for (const b of der) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/.{64}/g, "$&\n");
  const pem =
    `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;

  return { pem, keyBits, signTbs, signTbsHighS };
}
