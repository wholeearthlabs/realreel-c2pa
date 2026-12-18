// An upload can timestamp the capture it was made from, in its own
// `c2pa.time-stamp` assertion. The capture's certificate is then judged as of
// the stamp, so only a genuine one may count. Pins what c2pa-rs does with each.
//
// Fixtures: capture-timestamp-<name>.jpg, web uploads signed with throwaway
// certificates under capture-timestamp-root.pem. Their captures carry no
// timestamp of their own, and their certificate ended 2026-12-18T22:11:18Z.
//   genuine            as the web-signer makes it
//   altered            the same token with one byte changed
//   other-capture      the token of another capture by the same key
//   unknown-authority  a token from an authority under no trusted root
//   late               a token fetched two seconds after the certificate ended

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { runCrjsonHarness } from "../src/harness/crjson.js";
import { loadTrustConfig } from "../src/trust/loader.js";
import type { TrustConfig } from "../src/trust/types.js";
import { verify } from "../src/verify.js";
import { fixture, fixturesReady, harnessAvailable } from "./harness/_support.js";

const REFUSED = ["altered", "other-capture", "unknown-authority", "late"];
const file = (name: string) => `capture-timestamp-${name}.jpg`;
const ready = await fixturesReady(["genuine", ...REFUSED].map(file));
const root = fixture("capture-timestamp-root.pem");

describe.skipIf(!ready)("an upload's timestamp of an expired capture", () => {
  const dir = mkdtempSync(join(tmpdir(), "capture-timestamp-"));
  let trustConfig: TrustConfig;

  beforeAll(async () => {
    const source = (id: string, profile: string) =>
      `  - { id: ${id}, name: ${id}, root_cert: ${root}, verification_profile: ${profile} }\n`;
    writeFileSync(
      join(dir, "trust-sources.yaml"),
      `sources:\n${source("realreel", "realreel")}${source("realreel-web", "realreel_web")}` +
        `tsa_roots:\n  - { id: test-tsa, name: test-tsa, root_cert: ${root}, client_bundle: false }\n`,
    );
    trustConfig = await loadTrustConfig(join(dir, "trust-sources.yaml"));
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const post = (name: string) =>
    verify({
      assetBytes: readFileSync(fixture(file(name))),
      mimeType: "image/jpeg",
      expectedUserId: "user",
      declaredLocation: "none",
      trustConfig,
      datastore: {
        lookup: async () => ({
          platform: "web",
          revoked_at: null,
          issued_at: "2026-12-18T00:00:00Z",
          expires_at: "2027-06-16T00:00:00Z",
        }),
        burnWebUpload: async () => undefined,
      } as never,
    });

  it("keeps the post valid when it is genuine", async () => {
    expect((await post("genuine")).sanitizedManifest.validation_state).toBe("trusted");
  });

  it.each(REFUSED)("doesn't when it is not: %s", async (name) => {
    await expect(post(name)).rejects.toMatchObject({
      code: "UNTRUSTED_ISSUER",
      detail: "signing certificate untrusted",
    });
  });

  describe.skipIf(!harnessAvailable)("in crJSON", () => {
    const stateAt = (name: string, validationTime: string) => {
      const pem = readFileSync(root, "utf8");
      const { record } = runCrjsonHarness({
        assetPath: fixture(file(name)),
        trustListPem: pem,
        tsaTrustListPem: pem,
        validationTime: new Date(validationTime),
      });
      expect(record.engineAgreement).toMatchObject({ checked: true, agree: true });
      return record.engineVerdict!.validationState;
    };

    it("is all that counts once the certificate has ended", () => {
      expect(stateAt("genuine", "2026-12-18T22:11:10Z")).toBe("Trusted");
      expect(stateAt("genuine", "2035-01-01T00:00:00Z")).toBe("Trusted");
      expect(stateAt("altered", "2026-12-18T22:11:10Z")).toBe("Trusted");
      for (const name of REFUSED) expect(stateAt(name, "2035-01-01T00:00:00Z")).toBe("Valid");
    });
  });
});
