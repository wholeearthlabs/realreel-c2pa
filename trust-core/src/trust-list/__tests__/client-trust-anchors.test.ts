// Self-contained sanity for the generated client trust anchors — runs in
// trust-core's own suite so a trust-core-only change can't ship a mangled
// bundle without this package's tests noticing. (Byte-lockstep against the
// verifier's boot-time pools lives in the verifier workspace:
// verifier/__tests__/client-trust-anchors-lockstep.test.ts.)

import { describe, it, expect } from "vitest";
import { X509Certificate } from "node:crypto";

import { CLIENT_TRUST_ANCHORS } from "../client-trust-anchors.generated.js";

const CERT_BLOCK =
  /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

// Floors: a regeneration that falls below them lost real trust material.
describe.each([
  ["signerAnchorsPem", 3], // RealReel, Google, Trufo
  ["tsaAnchorsPem", 10], // the C2PA TSA list and our two general-purpose TSAs
] as const)("CLIENT_TRUST_ANCHORS.%s (generated bundle)", (key, floor) => {
  const pem = CLIENT_TRUST_ANCHORS[key];

  it("holds a plausible number of well-paired certificate blocks", () => {
    const begins = pem.match(/-----BEGIN CERTIFICATE-----/g) ?? [];
    const ends = pem.match(/-----END CERTIFICATE-----/g) ?? [];
    expect(begins.length).toBe(ends.length);
    expect(begins.length).toBeGreaterThanOrEqual(floor);
  });

  it("every block parses as an X.509 certificate", () => {
    for (const block of pem.match(CERT_BLOCK) ?? []) {
      expect(() => new X509Certificate(block)).not.toThrow();
    }
  });

  it("contains no private key material", () => {
    expect(pem).not.toMatch(/PRIVATE KEY/);
  });

  it("survived the template-literal emitter unmangled", () => {
    expect(pem).not.toContain("`");
    expect(pem).not.toContain("${");
  });
});
