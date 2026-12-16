// Targeted tests for loadTrustConfig invariants that don't surface
// via the end-to-end verify-*.test.ts fixtures.
//
// Today the suite covers exactly one invariant: every YAML source id
// must have a matching @realreel/c2pa-trust-core TRUSTED_ISSUERS row.
// This replaces the deleted trust-list-yaml-lockstep.test.ts (which
// guarded YAML/shared drift on the issuer_match field — no longer a
// distinct concern after f00153b's single-source refactor) with a
// runtime startup-time check inside the loader, plus this assertion
// that the check fires.

import { describe, it, expect, afterAll } from "vitest";
import { writeFile, rm, mkdir, copyFile } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

import { loadTrustConfig } from "../src/trust/loader.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const VERIFIER_ROOT = resolve(HERE, "..");

// Temporary fixture dir lives under __tests__/ so vitest's testPathIgnore
// glob picks it up cleanly and the real trust-sources tree is untouched.
// Listed in verifier/__tests__/.gitignore so a Ctrl-C-interrupted run
// doesn't leave the dir tracked in `git status`.
const TMP_DIR = resolve(HERE, ".tmp-trust-loader");

async function writeYamlFixture(yaml: string): Promise<string> {
  // mkdir is recursive + idempotent, so each fixture call ensures the
  // tree exists from scratch. No beforeAll bootstrap needed.
  await mkdir(TMP_DIR, { recursive: true });
  // The loader resolves root_cert paths relative to the YAML's directory,
  // so we co-locate a real PEM next to the YAML to keep the load happy.
  // Reuse the realreel root — it's just bytes the loader reads into the
  // bundle; nothing in the invariant test path looks at its content.
  await mkdir(resolve(TMP_DIR, "trust-sources", "realreel"), { recursive: true });
  await copyFile(
    resolve(VERIFIER_ROOT, "trust-sources", "realreel", "realreel-c2pa-root.pem"),
    resolve(TMP_DIR, "trust-sources", "realreel", "root.pem"),
  );
  const yamlPath = resolve(TMP_DIR, "trust-sources.yaml");
  await writeFile(yamlPath, yaml, "utf-8");
  return yamlPath;
}

afterAll(async () => {
  await rm(TMP_DIR, { recursive: true, force: true });
});

async function writeYamlFixtureWithTsa(yaml: string): Promise<string> {
  // Same as writeYamlFixture but ALSO stages a c2pa-tsa/ subdir with a
  // copy of an existing PEM (any PEM works — the loader just reads the
  // bytes into the trust bundle, doesn't parse them at load time). The
  // realreel root is reused for convenience.
  await mkdir(TMP_DIR, { recursive: true });
  await mkdir(resolve(TMP_DIR, "trust-sources", "realreel"), { recursive: true });
  await mkdir(resolve(TMP_DIR, "trust-sources", "c2pa-tsa"), { recursive: true });
  await copyFile(
    resolve(VERIFIER_ROOT, "trust-sources", "realreel", "realreel-c2pa-root.pem"),
    resolve(TMP_DIR, "trust-sources", "realreel", "root.pem"),
  );
  await copyFile(
    resolve(VERIFIER_ROOT, "trust-sources", "c2pa-tsa", "c2pa-tsa-trust-list.pem"),
    resolve(TMP_DIR, "trust-sources", "c2pa-tsa", "c2pa-tsa-trust-list.pem"),
  );
  const yamlPath = resolve(TMP_DIR, "trust-sources.yaml");
  await writeFile(yamlPath, yaml, "utf-8");
  return yamlPath;
}

describe("loadTrustConfig — YAML/TRUSTED_ISSUERS lockstep", () => {
  it("throws when a YAML entry's id has no matching TRUSTED_ISSUERS row", async () => {
    // Inverse-direction check: deleting the YAML lockstep test from
    // f00153b left this hole open (a YAML entry like `id: leica`
    // without a matching shared-package entry would load its PEM into
    // the trust bundle but fail-closed at dispatch with no signal).
    // The loader now throws at startup; this assertion confirms it.
    const yamlPath = await writeYamlFixture(`
sources:
  - id: leica
    name: Leica
    description: A vendor that hasn't been registered in TRUSTED_ISSUERS.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: wrap_parent_only
`);
    await expect(loadTrustConfig(yamlPath)).rejects.toThrow(
      /id 'leica' has no matching entry in .* TRUSTED_ISSUERS/,
    );
  });

  it("accepts a YAML entry whose id IS in TRUSTED_ISSUERS", async () => {
    // Sanity check on the positive path — uses 'realreel' which is
    // registered in the shared trust list.
    const yamlPath = await writeYamlFixture(`
sources:
  - id: realreel
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: realreel
`);
    const config = await loadTrustConfig(yamlPath);
    expect(config.sources).toHaveLength(1);
    expect(config.sources[0]!.id).toBe("realreel");
    expect(config.loadedIds.has("realreel")).toBe(true);
  });

  it.each([
    ["realreel-web", "realreel"],
    ["realreel", "realreel_web"],
  ])("throws when '%s' is declared with the profile '%s'", async (id, profile) => {
    const yamlPath = await writeYamlFixture(`
sources:
  - id: ${id}
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: ${profile}
`);
    await expect(loadTrustConfig(yamlPath)).rejects.toThrow(/upload-only/);
  });

  it("loads tsa_roots into trustAnchorsBundle without requiring TRUSTED_ISSUERS membership", async () => {
    // TSA roots don't sign content — they sign timestamps over
    // signatures. They're trust-pool members but not content issuers,
    // so they're exempt from the TRUSTED_ISSUERS lockstep check. The
    // loader concatenates them into the same trustAnchorsBundle (single
    // c2pa-rs trust pool for both signing-cert and TSA validation) but
    // does NOT include them in loadedIds (which is used by
    // identifyTrustSource() to route content manifests, never TSAs).
    const yamlPath = await writeYamlFixtureWithTsa(`
sources:
  - id: realreel
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: realreel

tsa_roots:
  - id: c2pa-tsa-list
    name: C2PA TSA Trust List
    description: Test fixture.
    root_cert: trust-sources/c2pa-tsa/c2pa-tsa-trust-list.pem
`);
    const config = await loadTrustConfig(yamlPath);
    expect(config.sources).toHaveLength(1);
    expect(config.tsaRoots).toHaveLength(1);
    expect(config.tsaRoots[0]!.id).toBe("c2pa-tsa-list");
    expect(config.tsaRoots[0]!.rootCertPem).toContain("BEGIN CERTIFICATE");
    // Bundle contains BOTH the signer root and the TSA roots.
    expect(config.trustAnchorsBundle).toContain(config.sources[0]!.rootCertPem.trim());
    expect(config.trustAnchorsBundle).toContain(config.tsaRoots[0]!.rootCertPem.trim());
    // loadedIds is for content-issuer routing — TSAs are excluded.
    expect(config.loadedIds.has("realreel")).toBe(true);
    expect(config.loadedIds.has("c2pa-tsa-list")).toBe(false);
  });

  it("accepts a YAML without tsa_roots (backwards-compatible)", async () => {
    // tsa_roots is optional — older / minimal configs without it must
    // still load successfully. sigTst2-bearing manifests will fail
    // verification (no TSA roots in the trust pool), but legacy
    // non-sigTst2 manifests are unaffected.
    const yamlPath = await writeYamlFixture(`
sources:
  - id: realreel
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: realreel
`);
    const config = await loadTrustConfig(yamlPath);
    expect(config.tsaRoots).toEqual([]);
  });

  it("throws when a tsa_roots entry is missing id", async () => {
    // Just enough validation to catch obvious YAML typos. TSA entries
    // intentionally skip the heavier checks signers get (no lockstep,
    // no profile, no revocation flag).
    const yamlPath = await writeYamlFixtureWithTsa(`
sources:
  - id: realreel
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: realreel

tsa_roots:
  - name: Missing id
    description: bogus
    root_cert: trust-sources/c2pa-tsa/c2pa-tsa-trust-list.pem
`);
    await expect(loadTrustConfig(yamlPath)).rejects.toThrow(
      /tsa_roots entry .* missing or non-string 'id'/,
    );
  });

  it("throws when a tsa_roots entry is missing root_cert", async () => {
    // Mirror of the missing-id case for the second required field.
    // Caught by validateTsaRootConfig — independent branch from the
    // id check so a typo in either field surfaces cleanly.
    const yamlPath = await writeYamlFixtureWithTsa(`
sources:
  - id: realreel
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: realreel

tsa_roots:
  - id: c2pa-tsa-no-cert
    name: TSA without root_cert
    description: Forgot to set root_cert
`);
    await expect(loadTrustConfig(yamlPath)).rejects.toThrow(
      /tsa_roots entry .*'c2pa-tsa-no-cert': missing or non-string 'root_cert'/,
    );
  });

  it("throws on a duplicate tsa_roots id (silent double-bundling guard)", async () => {
    // Without this check, two YAML entries with the same id would both
    // concatenate their PEMs into trustAnchorsBundle. Harmless at the
    // crypto layer (cert pool is set-like) but a misconfiguration we
    // want to surface so operators don't accidentally maintain dead
    // entries thinking they were overridden.
    const yamlPath = await writeYamlFixtureWithTsa(`
sources:
  - id: realreel
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: realreel

tsa_roots:
  - id: dup
    name: First entry
    description: a
    root_cert: trust-sources/c2pa-tsa/c2pa-tsa-trust-list.pem
  - id: dup
    name: Second entry
    description: b
    root_cert: trust-sources/c2pa-tsa/c2pa-tsa-trust-list.pem
`);
    await expect(loadTrustConfig(yamlPath)).rejects.toThrow(
      /duplicate id 'dup'/,
    );
  });

  it("throws when a tsa_roots id collides with a sources id (cross-section collision)", async () => {
    // Sources and tsa_roots share one id namespace. Even though
    // loadedIds only contains signer ids today, accepting a collision
    // would poison any future cross-section lookup. Easier to forbid
    // up front than to retro-fit later.
    const yamlPath = await writeYamlFixtureWithTsa(`
sources:
  - id: realreel
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: realreel

tsa_roots:
  - id: realreel
    name: Collides with the signer id
    description: bogus
    root_cert: trust-sources/c2pa-tsa/c2pa-tsa-trust-list.pem
`);
    await expect(loadTrustConfig(yamlPath)).rejects.toThrow(
      /duplicate id 'realreel'.*already declared as source.*conflicts with tsa_root/,
    );
  });

  it("throws on an unknown verification_profile literal", async () => {
    // Guards against silent acceptance of a stale or typo'd profile name
    // (e.g. `c2pa_standard` post-rename, or a typo'd literal). The loader
    // validator at loader.ts:131 enumerates the accepted literals in its
    // error message to point operators at the right values.
    const yamlPath = await writeYamlFixture(`
sources:
  - id: realreel
    name: RealReel
    description: Test fixture with bogus profile.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: c2pa_standard
`);
    await expect(loadTrustConfig(yamlPath)).rejects.toThrow(
      /unknown verification_profile 'c2pa_standard'.*realreel, realreel_web, wrap_parent_only/,
    );
  });
});

// ---------------------------------------------------------------
// revocation: per-source OCSP responders
// ---------------------------------------------------------------

/** A realreel source plus a pixel source carrying `revocationYaml` (already
 *  indented four spaces, or empty). Both point at the same PEM: the loader
 *  only reads bytes. */
function withPixel(revocationYaml: string): string {
  return `
sources:
  - id: realreel
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: realreel
  - id: pixel
    name: Google Pixel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: wrap_parent_only
${revocationYaml}`;
}

describe("loadTrustConfig — revocation", () => {
  it("parses the block and unions ocsp_hosts", async () => {
    const yamlPath = await writeYamlFixture(
      withPixel(`    revocation:
      ocsp_hosts: ["http://c2pa-ocsp.pki.goog", "https://*.pki.goog:8443"]
`),
    );
    const config = await loadTrustConfig(yamlPath);
    expect(config.sources.find((s) => s.id === "pixel")!.revocation).toEqual({
      ocsp_hosts: ["http://c2pa-ocsp.pki.goog", "https://*.pki.goog:8443"],
    });
    expect(config.sources.find((s) => s.id === "realreel")!.revocation).toBeUndefined();
    expect(config.ocspHosts).toEqual(["http://c2pa-ocsp.pki.goog", "https://*.pki.goog:8443"]);
  });

  it("ocspHosts is empty when no source declares revocation", async () => {
    const config = await loadTrustConfig(await writeYamlFixture(withPixel("")));
    expect(config.ocspHosts).toEqual([]);
  });

  it("rejects a host pattern that is not scheme://[*.]host[:port]", async () => {
    for (const bad of [
      "c2pa-ocsp.pki.goog",
      "http://c2pa-ocsp.pki.goog/",
      "http://c2pa-ocsp.pki.goog/ocsp",
      "http://*pki.goog",
      "ftp://c2pa-ocsp.pki.goog",
      "http://user@c2pa-ocsp.pki.goog",
    ]) {
      const yamlPath = await writeYamlFixture(
        withPixel(`    revocation:
      ocsp_hosts: ["${bad}"]
`),
      );
      await expect(loadTrustConfig(yamlPath), bad).rejects.toThrow(
        /is not a scheme-pinned host pattern/,
      );
    }
  });

  it("rejects a block without ocsp_hosts, an empty ocsp_hosts, and a non-mapping", async () => {
    for (const block of ["    revocation: {}\n", "    revocation:\n      ocsp_hosts: []\n"]) {
      await expect(
        loadTrustConfig(await writeYamlFixture(withPixel(block))),
        block,
      ).rejects.toThrow(/'revocation.ocsp_hosts' must be a non-empty list/);
    }
    await expect(
      loadTrustConfig(await writeYamlFixture(withPixel("    revocation: yes\n"))),
    ).rejects.toThrow(/'revocation' must be a mapping with 'ocsp_hosts'/);
  });

  it("rejects unknown revocation keys (the retired on_unreachable included)", async () => {
    const yamlPath = await writeYamlFixture(
      withPixel(`    revocation:
      ocsp_hosts: ["http://c2pa-ocsp.pki.goog"]
      on_unreachable: allow
`),
    );
    await expect(loadTrustConfig(yamlPath)).rejects.toThrow(
      /unknown 'revocation' key 'on_unreachable'/,
    );
  });

  it("rejects revocation on a realreel-profile source", async () => {
    const yamlPath = await writeYamlFixture(`
sources:
  - id: realreel
    name: RealReel
    description: Test fixture.
    root_cert: trust-sources/realreel/root.pem
    verification_profile: realreel
    revocation:
      ocsp_hosts: ["http://ocsp.realreel.xyz"]
`);
    await expect(loadTrustConfig(yamlPath)).rejects.toThrow(
      /a 'realreel' source cannot declare 'revocation'/,
    );
  });

  it("the production trust list declares Google's responder for Pixel, Trufo's for ProofMode, and nothing for RealReel", async () => {
    const config = await loadTrustConfig(resolve(VERIFIER_ROOT, "trust-sources.yaml"));
    expect(config.ocspHosts).toEqual(["http://c2pa-ocsp.pki.goog", "https://ocsp.trufo.ai"]);
    expect(config.sources.find((s) => s.id === "pixel")!.revocation).toEqual({
      ocsp_hosts: ["http://c2pa-ocsp.pki.goog"],
    });
    expect(config.sources.find((s) => s.id === "proofmode")!.revocation).toEqual({
      ocsp_hosts: ["https://ocsp.trufo.ai"],
    });
    for (const s of config.sources.filter((s) => s.verification_profile === "realreel")) {
      expect(s.revocation, s.id).toBeUndefined();
    }
  });
});
