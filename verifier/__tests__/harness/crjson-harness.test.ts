// Correctness of the crJSON conformance harness ITSELF (src/harness/crjson.ts):
// that each Program input reaches the validator, that the output is the spec's
// crJSON, that it is deterministic, and that the deployed engine agrees with
// it. Deliberately separate from crjson-goldens.test.ts, which USES the
// harness as regression infrastructure — if the harness were wrong, goldens
// would bake the bug in and every golden test would agree with it.
//
// Needs c2patool + faketime on PATH (skips otherwise; CI sets
// CRJSON_HARNESS_REQUIRED=1 so it can't skip there — see _support.ts).

import { describe, it, expect } from "vitest";
import {
  compareWithEngine,
  CrjsonHarnessError,
  ENGINE_IDENTITY,
  harnessSettings,
  mimeTypeForAsset,
  parseValidationTime,
  pemCertificates,
  runCrjsonHarness,
  toFaketime,
  type CrjsonDocument,
} from "../../src/harness/crjson.js";
import { C2PA_SIGNING_EKU_CONFIG } from "../../src/verify.js";
import { buildVerifierSettings } from "../../src/verify.js";
import { AT, fixture, fixturesReady, harnessAvailable, schemaErrors, TRUST_LISTS, TSA_LISTS } from "./_support.js";

// ── Pure pieces (no external tools) ─────────────────────────────────────────

describe("harness inputs", () => {
  it("counts PEM certificates and tolerates an empty bundle", () => {
    expect(pemCertificates(TRUST_LISTS.production)).toHaveLength(3);
    expect(pemCertificates(TSA_LISTS.production).length).toBeGreaterThan(10);
    expect(pemCertificates("")).toEqual([]);
    expect(pemCertificates("not a pem")).toEqual([]);
  });

  it("builds the settings through the verifier's own builder, each list its own anchors, and no network", () => {
    const settings = JSON.parse(harnessSettings(TRUST_LISTS.production, TSA_LISTS.production)) as {
      trust: { anchors: Array<{ trust_kind: string; trust_anchors: string }> };
      core: { allowed_network_hosts: string[] };
      verify: Record<string, unknown>;
    };
    const [signer, tsa] = [TRUST_LISTS.production, TSA_LISTS.production].map(pemCertificates);
    expect(settings.trust.anchors.map((a) => [a.trust_kind, pemCertificates(a.trust_anchors)])).toEqual([
      ["manifest", signer],
      ["tsa", tsa],
    ]);
    // Byte-identical to what verify.ts hands c2pa-node for the same anchors
    // with network revocation off — the time-stamp-trust flag rides along,
    // the host allow-list is empty and OCSP fetch is off, so the output is a
    // function of its inputs (conformance evidence must be deterministic).
    expect(harnessSettings(TRUST_LISTS.production, TSA_LISTS.production)).toBe(
      buildVerifierSettings({ signerAnchorsPem: signer!.join("\n"), tsaAnchorsPem: tsa!.join("\n"), ocspHosts: [] }),
    );
    expect(settings.core).toEqual({ allowed_network_hosts: [] });
    expect(settings.verify).toMatchObject({
      verify_timestamp_trust: true,
      remote_manifest_fetch: false,
      ocsp_fetch: false,
    });
  });

  it("omits the anchors key when both lists are empty (c2pa-rs rejects an empty anchor string)", () => {
    const settings = JSON.parse(harnessSettings("", "")) as { trust?: object };
    expect(settings.trust).toEqual({ trust_config: C2PA_SIGNING_EKU_CONFIG });
  });

  it("parses the validation time strictly as RFC 3339 with an offset", () => {
    expect(parseValidationTime("2026-08-17T00:00:00Z").toISOString()).toBe("2026-08-17T00:00:00.000Z");
    expect(parseValidationTime("2026-08-17t01:30:00.5+02:00").toISOString()).toBe("2026-08-16T23:30:00.500Z");
    expect(parseValidationTime("2016-12-31T23:59:60Z").toISOString()).toBe("2016-12-31T23:59:59.000Z"); // leap second
    // No offset → would be local time under new Date(); refused instead.
    for (const bad of ["2026-08-17T00:00:00", "08/17/2026", "2026-08-17", "2026-13-01T00:00:00Z", ""]) {
      expect(() => parseValidationTime(bad), bad).toThrow(expect.objectContaining({ kind: "input" }));
    }
  });

  it("formats the validation instant as libfaketime's frozen-clock syntax, UTC, second precision", () => {
    expect(toFaketime(new Date("2031-01-01T00:00:00Z"))).toBe("2031-01-01 00:00:00");
    expect(toFaketime(new Date("2026-08-17T23:59:59.999-01:00"))).toBe("2026-08-18 00:59:59");
    expect(() => toFaketime(new Date("nope"))).toThrow(CrjsonHarnessError);
  });

  it("maps asset extensions to the MIME type c2pa-node needs, null when unknown", () => {
    expect(mimeTypeForAsset("a.JPG")).toBe("image/jpeg");
    expect(mimeTypeForAsset("clip.mov")).toBe("video/quicktime");
    expect(mimeTypeForAsset("mystery.xyz")).toBeNull();
  });
});

describe("compareWithEngine", () => {
  const status = (code: string, url = "u") => ({ code, url, explanation: "x" });
  const doc = (active: string, failure: ReturnType<typeof status>[], deltaUri?: string): CrjsonDocument =>
    ({
      "@context": {},
      jsonGenerator: { name: "t", version: "0.0.0" },
      manifests: [
        {
          label: active,
          assertions: {},
          signature: {},
          validationResults: { success: [status("claimSignature.validated")], informational: [], failure, specVersion: "2.3.0", validationTime: "t" },
          ...(deltaUri
            ? { ingredientDeltas: [{ ingredientAssertionURI: deltaUri, validationDeltas: { success: [status("ingredient.manifest.validated")], informational: [], failure: [] } }] }
            : {}),
        },
      ],
    }) as CrjsonDocument;
  const engine = (active: string, failure: ReturnType<typeof status>[], deltaUri?: string) => ({
    found: true,
    activeManifest: active,
    validationResults: {
      activeManifest: { success: [{ code: "claimSignature.validated", url: "u", explanation: "different wording" }], informational: [], failure },
      ingredientDeltas: deltaUri ? [{ ingredientAssertionURI: deltaUri, validationDeltas: { success: [status("ingredient.manifest.validated")], informational: [], failure: [] } }] : [],
    },
  });

  it("agrees when codes and urls match, ignoring explanation wording", () => {
    expect(compareWithEngine(doc("m1", [], "d1"), engine("m1", [], "d1"))).toEqual([]);
  });

  it("reports a differing active manifest, differing failure set, and a one-sided delta", () => {
    expect(compareWithEngine(doc("m1", []), engine("m2", []))).toEqual([expect.stringMatching(/active manifest: crJSON m1 vs engine m2/)]);
    expect(compareWithEngine(doc("m1", [status("signingCredential.expired")]), engine("m1", []))).toEqual([
      expect.stringMatching(/activeManifest\.failure: crJSON \[signingCredential\.expired @ u\] vs engine \[\]/),
    ]);
    expect(compareWithEngine(doc("m1", [], "d1"), engine("m1", []))).toEqual([expect.stringMatching(/ingredientDeltas: crJSON-only \[d1 .*\] engine-only \[\]/)]);
  });

  it("flags a delta hung off the wrong manifest even when the status multiset matches", () => {
    const uri = "self#jumbf=/c2pa/m2/c2pa.assertions/c2pa.ingredient.v3";
    expect(compareWithEngine(doc("m1", [], uri), engine("m1", [], uri))).toEqual([expect.stringMatching(/placed under manifest m1/)]);
  });

  it("treats 'engine found nothing' as agreement only for an empty document", () => {
    expect(compareWithEngine({ "@context": {}, manifests: [], jsonGenerator: { name: "t", version: "0.0.0" } }, { found: false })).toEqual([]);
    expect(compareWithEngine(doc("m1", []), { found: false })).toEqual([expect.stringMatching(/engine found no manifest store/)]);
  });
});

// ── End to end (c2patool + faketime + c2pa-node) ────────────────────────────

const V2 = "v2-hierarchy-signed.jpg";
const REALREEL = "realreel-uploaded.jpg";
const DRAINED = "realreel-drained.jpg";
const PIXEL_WRAP = "pixel-uploaded.jpg";
const PIXEL_OG = "pixel-og.jpg";
const PIXEL_EDITED = "pixel-edited.jpg";
const NO_MANIFEST = "synthetic-usercomment.jpg";
const ALL_SIGNED = [V2, REALREEL, DRAINED, PIXEL_WRAP, PIXEL_OG];
// The device captures postdate AT.baseline; validate each inside its own leaves.
const DEVICES = new Set([REALREEL, DRAINED, PIXEL_WRAP]);
const instantFor = (name: string) => (DEVICES.has(name) ? AT.devices : AT.baseline);

const ready = await fixturesReady([...ALL_SIGNED, PIXEL_EDITED, NO_MANIFEST]);

const production = { trustListPem: TRUST_LISTS.production, tsaTrustListPem: TSA_LISTS.production };
const codes = (doc: CrjsonDocument, group: "failure" | "informational", manifest = 0) =>
  doc.manifests[manifest].validationResults[group].map((e) => e.code);

describe.skipIf(!harnessAvailable || !ready)("runCrjsonHarness (end to end)", () => {
  it("emits spec-2.4 crJSON for every signed fixture, and the deployed engine agrees with each", () => {
    for (const name of ALL_SIGNED) {
      const at = instantFor(name);
      const iso = at.toISOString().replace(".000Z", "");
      const run = runCrjsonHarness({ assetPath: fixture(name), ...production, validationTime: at });
      expect(schemaErrors(run.crjson), name).toEqual([]);
      expect(run.crjson.manifests.length, name).toBeGreaterThan(0);
      // The active manifest leads (§3.4) and carries the injected instant.
      expect(run.crjson.manifests[0].validationResults.validationTime, name).toBe(`${iso}+00:00`);
      expect(run.record.engineAgreement, name).toEqual({ checked: true, agree: true, differences: [] });
      expect(run.record.engine).toEqual(ENGINE_IDENTITY);
      expect(run.record.validator.crjsonOrigin).toBe("c2patool");
      expect(run.record.inputs.validationTime).toBe(`${iso}Z`);
    }
  });

  it("pins the validator/engine pair: same c2pa-rs minor, versions as recorded in README", () => {
    // Bump these together with ci.yml, the Dockerfile stage and the README
    // table; the cross-check only means "same engine" while the minor matches.
    const run = runCrjsonHarness({ assetPath: fixture(V2), ...production, validationTime: AT.baseline });
    expect(run.record.validator.c2patool).toBe("c2patool 0.28.2");
    expect(run.record.validator.c2paRs).toBe("0.91.2");
    expect(ENGINE_IDENTITY).toEqual({ package: "@contentauth/c2pa-node", version: "0.9.10", c2paRs: "0.91.3" });
    expect(run.record.validator.c2paRs!.split(".").slice(0, 2)).toEqual(ENGINE_IDENTITY.c2paRs!.split(".").slice(0, 2));
    // c2pa-rs's own statement of the spec it validated against (a constant in
    // its crJSON serializer) — not ours to rewrite; noticed here if it moves.
    for (const m of run.crjson.manifests) expect(m.validationResults.specVersion).toBe("2.3.0");
  });

  it("is byte-deterministic for the same inputs (frozen clock)", () => {
    const a = runCrjsonHarness({ assetPath: fixture(DRAINED), ...production, validationTime: AT.devices });
    const b = runCrjsonHarness({ assetPath: fixture(DRAINED), ...production, validationTime: AT.devices });
    expect(a.crjsonText).toBe(b.crjsonText);
    expect(a.record.inputs.asset.sha256).toBe(b.record.inputs.asset.sha256);
  });

  it("validation time reaches the validator: an untimestamped leaf expires when the clock passes notAfter", () => {
    // v2-hierarchy-signed.jpg: no time-stamp, leaf notAfter 2026-10-25. The
    // chain check also requires every certificate to be valid at signing
    // time (the clock, untimestamped), so an expired leaf reads untrusted too.
    const inputs = { assetPath: fixture(V2), trustListPem: TRUST_LISTS.v2TestRoot, tsaTrustListPem: TSA_LISTS.production };
    const now = runCrjsonHarness({ ...inputs, validationTime: AT.baseline });
    const later = runCrjsonHarness({ ...inputs, validationTime: AT.future });
    expect(codes(now.crjson, "failure")).toEqual([]);
    expect(codes(later.crjson, "failure")).toEqual(["signingCredential.untrusted", "signingCredential.expired"]);
    expect(later.crjson.manifests[0].validationResults.validationTime).toBe("2031-01-01T00:00:00+00:00");
    // …and the deployed engine moved with it.
    expect(later.record.engineAgreement.agree).toBe(true);
  });

  it("validation time does NOT expire a time-stamped signature (TSA-anchored validity)", () => {
    // pixel-og.jpg: leaf notAfter 2026-05-06, Google-TSA countersigned —
    // valid at both instants because validity is judged at the time-stamp.
    for (const at of [AT.baseline, AT.future]) {
      const run = runCrjsonHarness({ assetPath: fixture(PIXEL_OG), ...production, validationTime: at });
      expect(codes(run.crjson, "failure")).toEqual([]);
      expect(run.record.engineVerdict?.validationState).toBe("Trusted");
    }
  });

  it("the C2PA trust list reaches the validator: the same asset is trusted or not by the supplied anchors", () => {
    const withRoot = runCrjsonHarness({ assetPath: fixture(V2), trustListPem: TRUST_LISTS.v2TestRoot, tsaTrustListPem: TSA_LISTS.production, validationTime: AT.baseline });
    const withoutRoot = runCrjsonHarness({ assetPath: fixture(V2), ...production, validationTime: AT.baseline });
    expect(codes(withRoot.crjson, "failure")).toEqual([]);
    // The verifier's own engine reads the mixed-curve v2 chain the same way
    // (verify-v2-hierarchy.test.ts relies on this pin).
    expect(withRoot.record.engineAgreement).toMatchObject({ checked: true, agree: true });
    expect(codes(withoutRoot.crjson, "failure")).toEqual(["signingCredential.untrusted"]);
  });

  it("wrap mode: a root present only in the TSA list still anchors a claim signer (c2pa-rs < 0.92)", () => {
    // "Google C2PA Root CA G3" signs both the Pixel camera ICA and Google's
    // TSA ICAs and is on the official C2PA TSA Trust List; before 0.92 c2pa-rs
    // checks a signer against TSA anchors too (trust/types.ts "RESIDUAL"). So
    // dropping the Pixel root from the C2PA list changes nothing while the TSA list carries it; only
    // dropping both leaves the wrapped parent untrusted. Its leaf is past
    // notAfter (2026-12-12) on the clock, but the Stage-2 ingredient recorded
    // claimSignature.insideValidity for it, and c2pa-rs drops a live expiry so
    // attested; untrusted alone leaves the store Valid, not Invalid. The
    // policy layer, not the engine, scopes anchor roles; this pins the raw
    // engine. The wrapped parent's trust shows only in its FAILURE codes:
    // c2patool emits no per-manifest positive signingCredential code for an
    // ingredient, so "anchored" is the empty failure list the no-anchor
    // variant contrasts.
    const wrap = runCrjsonHarness({ assetPath: fixture(PIXEL_WRAP), ...production, validationTime: AT.devices });
    const noPixelRoot = runCrjsonHarness({ assetPath: fixture(PIXEL_WRAP), trustListPem: TRUST_LISTS.productionWithoutPixel, tsaTrustListPem: TSA_LISTS.production, validationTime: AT.devices });
    const noPixelNoTsa = runCrjsonHarness({ assetPath: fixture(PIXEL_WRAP), trustListPem: TRUST_LISTS.productionWithoutPixel, tsaTrustListPem: TSA_LISTS.empty, validationTime: AT.devices });
    for (const run of [wrap, noPixelRoot]) {
      expect(codes(run.crjson, "failure")).toEqual([]);
      expect(codes(run.crjson, "failure", 1)).toEqual([]);
    }
    expect(codes(noPixelNoTsa.crjson, "failure")).toEqual([]); // RealReel active: own root, still listed
    expect(codes(noPixelNoTsa.crjson, "failure", 1)).toEqual(["signingCredential.untrusted"]);
    expect(noPixelNoTsa.record.engineVerdict?.validationState).toBe("Valid");
    expect(noPixelNoTsa.record.engineAgreement.agree).toBe(true);
  });

  it("the TSA trust list reaches the validator: an empty list leaves the time-stamp untrusted", () => {
    const withTsa = runCrjsonHarness({ assetPath: fixture(REALREEL), ...production, validationTime: AT.devices });
    const noTsa = runCrjsonHarness({ assetPath: fixture(REALREEL), trustListPem: TRUST_LISTS.production, tsaTrustListPem: TSA_LISTS.empty, validationTime: AT.devices });
    expect(codes(withTsa.crjson, "informational")).not.toContain("timeStamp.untrusted");
    expect(codes(noTsa.crjson, "informational")).toContain("timeStamp.untrusted");
    expect(noTsa.record.inputs.tsaTrustList.certificates).toBe(0);
    expect(noTsa.record.engineAgreement.agree).toBe(true);
  });

  it("two empty lists trust nothing", () => {
    const run = runCrjsonHarness({ assetPath: fixture(REALREEL), trustListPem: TRUST_LISTS.empty, tsaTrustListPem: TSA_LISTS.empty, validationTime: AT.devices });
    expect(codes(run.crjson, "failure")).toEqual(["signingCredential.untrusted"]);
    expect(codes(run.crjson, "informational")).toContain("timeStamp.untrusted");
    expect(run.record.engineAgreement.agree).toBe(true);
  });

  it("an asset with no manifest store yields the empty document under the harness's own name", () => {
    const run = runCrjsonHarness({ assetPath: fixture(NO_MANIFEST), ...production, validationTime: AT.baseline });
    expect(run.crjson.manifests).toEqual([]);
    expect(run.crjson.jsonGenerator.name).toMatch(/crjson-harness/);
    expect(schemaErrors(run.crjson)).toEqual([]);
    expect(run.record.validator.c2paRs).toBeNull();
    expect(run.record.validator.crjsonOrigin).toBe("harness-empty-document");
    expect(run.record.validator.stderr).toMatch(/No claim found/);
    expect(run.record.engineVerdict).toEqual({ found: false, activeManifest: null, validationState: null });
    expect(run.record.engineAgreement.agree).toBe(true);
  });

  it("KNOWN LIMITATION (c2pa-rs ≤ 0.91.2): the crJSON serializer aborts on an ingredient v3 that breaks the CDDL co-presence rule", () => {
    // pixel-edited.jpg's ingredient has activeManifest without
    // validationResults; c2pa-rs's Ingredient serializer Errs and crjson.rs
    // propagates it, so c2patool exits instead of emitting `{}` for that
    // assertion (crJSON §3.6.1). The verifier still validates the file
    // (verify-pixel.test.ts). When upstream fixes it this fails: delete it
    // and add the fixture to the goldens.
    expect(() => runCrjsonHarness({ assetPath: fixture(PIXEL_EDITED), ...production, validationTime: AT.baseline })).toThrow(
      expect.objectContaining({ kind: "validator-failed", detail: expect.stringMatching(/activeManifest requires validationResults/) }),
    );
  });

  it("can skip the engine cross-check, and says so in the record", () => {
    const run = runCrjsonHarness({ assetPath: fixture(REALREEL), ...production, validationTime: AT.devices }, { crossCheck: false });
    expect(run.record.engineAgreement.checked).toBe(false);
    expect(run.record.engine).toBeNull();
    expect(run.record.engineVerdict).toBeNull();
  });

  it("refuses a trust list that has text but no PEM certificate, rather than treating it as empty", () => {
    expect(() =>
      runCrjsonHarness({ assetPath: fixture(REALREEL), trustListPem: "-----BEGIN TRUSTED CERTIFICATE-----\nMIIB\n-----END TRUSTED CERTIFICATE-----\n", tsaTrustListPem: TSA_LISTS.production, validationTime: AT.baseline }),
    ).toThrow(expect.objectContaining({ kind: "input", message: expect.stringMatching(/trust list contains no PEM/) }));
  });

  it("surfaces environment problems as typed errors", () => {
    expect(() => runCrjsonHarness({ assetPath: fixture(REALREEL), ...production, validationTime: AT.baseline }, { c2patool: "/nonexistent/c2patool" })).toThrow(
      expect.objectContaining({ kind: "c2patool-missing" }),
    );
    expect(() => runCrjsonHarness({ assetPath: fixture(REALREEL), ...production, validationTime: AT.baseline }, { faketime: "/nonexistent/faketime" })).toThrow(
      expect.objectContaining({ kind: "faketime-missing" }),
    );
    expect(() => runCrjsonHarness({ assetPath: fixture("does-not-exist.jpg"), ...production, validationTime: AT.baseline })).toThrow(
      expect.objectContaining({ kind: "input" }),
    );
  });
});
