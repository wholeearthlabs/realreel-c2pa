// Lockstep guard between the client's published trust anchors
// (@realreel/c2pa-trust-core/trust-anchors — what the app passes into
// photo-attest so its recorded ingredient validation trusts what the server
// trusts) and the pools this verifier builds at boot from trust-sources.yaml.
//
// On failure: `npm run codegen:trust-anchors` in trust-core/ and commit
// the regenerated client-trust-anchors.generated.ts.

import { describe, it, expect } from "vitest";
import { resolve } from "node:path";

import { CLIENT_TRUST_ANCHORS } from "@realreel/c2pa-trust-core/trust-anchors";
import { loadTrustConfig } from "../src/trust/loader.js";

const PROD_YAML = resolve(import.meta.dirname, "..", "trust-sources.yaml");

describe("client trust-anchors lockstep (trust-core ↔ verifier pools)", () => {
  it("both bundles byte-equal the loader's", async () => {
    const { signerAnchorsPem, tsaAnchorsPem } = await loadTrustConfig(PROD_YAML);
    expect(CLIENT_TRUST_ANCHORS).toEqual({ signerAnchorsPem, tsaAnchorsPem });
  });
});
