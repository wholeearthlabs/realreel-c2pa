// Pins the verifier's c2pa settings contract, as the JSON c2pa-rs gets. Every
// request c2pa-rs makes passes core.allowed_network_hosts — the OCSP responders trust-sources.yaml
// declares, or an empty list that blocks all of them — and remote_manifest_fetch
// stays off: an asset with no embedded manifest but a remote-manifest reference
// would otherwise make Reader.fromAsset GET an attacker-chosen URL from inside
// the verifier's network. ocsp_fetch turns on only with network revocation
// enabled AND a declared responder, so tests, local runs and the conformance
// harness never leave the machine. This guards a refactor silently dropping a
// flag with green CI.

import { Context } from "@contentauth/c2pa-node";
import { describe, it, expect } from "vitest";

import { buildVerifierSettings, C2PA_SIGNING_EKU_CONFIG, fetchesOcsp } from "../src/verify.js";
import type { TrustConfig } from "../src/trust/types.js";

const NO_HOSTS: TrustConfig = {
  sources: [],
  tsaRoots: [],
  loadedIds: new Set(),
  signerAnchorsPem: "-----BEGIN CERTIFICATE-----\nMIIBsigner\n-----END CERTIFICATE-----",
  tsaAnchorsPem: "-----BEGIN CERTIFICATE-----\nMIIBtsa\n-----END CERTIFICATE-----",
  ocspHosts: [],
};
const PIXEL_HOSTS: TrustConfig = {
  ...NO_HOSTS,
  ocspHosts: ["http://c2pa-ocsp.pki.goog"],
};

interface SettingsDocument {
  core: { allowed_network_hosts: string[] };
  verify: Record<string, unknown>;
  trust: Record<string, unknown>;
}
const sent = async (...args: Parameters<typeof buildVerifierSettings>): Promise<SettingsDocument> =>
  JSON.parse(await new Context(buildVerifierSettings(...args)).toJson()) as SettingsDocument;

describe("verifier c2pa settings", () => {
  it("offline by default: an empty allow-list blocks every c2pa-rs request; no remote-manifest or OCSP fetch", async () => {
    const settings = await sent(NO_HOSTS);
    expect(settings.core).toEqual({ allowed_network_hosts: [] });
    expect(settings.verify.remote_manifest_fetch).toBe(false);
    expect(settings.verify.ocsp_fetch).toBe(false);
  });

  it("the allow-list is always the declared responder set, even with network revocation off", async () => {
    const settings = await sent(PIXEL_HOSTS);
    expect(settings.core.allowed_network_hosts).toEqual(["http://c2pa-ocsp.pki.goog"]);
    expect(settings.verify.ocsp_fetch).toBe(false);
  });

  it("ocsp_fetch needs network revocation enabled AND a declared responder", async () => {
    expect((await sent(PIXEL_HOSTS, true)).verify.ocsp_fetch).toBe(true);
    expect((await sent(NO_HOSTS, true)).verify.ocsp_fetch).toBe(false);
    expect(fetchesOcsp(PIXEL_HOSTS, true)).toBe(true);
    expect(fetchesOcsp(PIXEL_HOSTS, false)).toBe(false);
    expect(fetchesOcsp(NO_HOSTS, true)).toBe(false);
  });

  it("remote-manifest fetch stays off with network revocation on", async () => {
    const settings = await sent(PIXEL_HOSTS, true);
    expect(settings.verify.remote_manifest_fetch).toBe(false);
    expect(settings.core.allowed_network_hosts).toEqual(["http://c2pa-ocsp.pki.goog"]);
  });

  it("still pins timestamp-trust verification on", async () => {
    expect((await sent(NO_HOSTS)).verify.verify_timestamp_trust).toBe(true);
  });

  it("pins the trust block: signer and timestamp anchors apart, plus the EKU list", async () => {
    // A dropped entry fails closed: without the signer
    // anchors every manifest reads signingCredential.untrusted, and without
    // the timestamp ones every timestamp reads untrusted; without the EKU list
    // a leaf carrying only C2PA claim-signing / document-signing EKUs reads
    // .invalid.
    const ekus = C2PA_SIGNING_EKU_CONFIG;
    const settings = await sent(NO_HOSTS);
    expect(settings.trust).toEqual({
      anchors: [
        {
          trust_anchors: NO_HOSTS.signerAnchorsPem,
          trust_uri: "manifest_system_anchors",
          trust_kind: "manifest",
          trust_config: ekus,
        },
        {
          trust_anchors: NO_HOSTS.tsaAnchorsPem,
          trust_uri: "tsa_system_anchors",
          trust_kind: "tsa",
        },
      ],
      trust_config: ekus,
    });
  });
});
