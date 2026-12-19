// Unit tests for structural-rule helpers. Pure-function tests against
// hand-built ManifestShape fixtures — no c2pa-rs, no I/O. Mirrors the
// shape the verifier's policy.test.ts exercises end-to-end against real
// JPEGs, with finer-grained coverage of each pure helper.

import { describe, it, expect } from "vitest";

import {
  APP_ATTEST_LABEL,
  PLAY_INTEGRITY_LABEL,
  requireFreshCapture,
  resolveParentOfIngredient,
  isTimestampUpdateManifest,
} from "../structure.js";
import type {
  ManifestShape,
  ManifestStoreShape,
} from "../../shapes/manifest.js";

describe("requireFreshCapture", () => {
  it("returns null when the manifest has no ingredients", () => {
    expect(requireFreshCapture({})).toBeNull();
    expect(requireFreshCapture({ ingredients: [] })).toBeNull();
  });

  it("returns the violation with parent labels when ingredients are present", () => {
    expect(
      requireFreshCapture({
        ingredients: [
          { active_manifest: "urn:test:editor1", relationship: "parentOf" },
          { active_manifest: "urn:test:editor2", relationship: "parentOf" },
        ],
      }),
    ).toEqual({
      parentLabels: ["urn:test:editor1", "urn:test:editor2"],
      ingredientCount: 2,
    });
  });

  it("surfaces unlabeled ingredients as '(unlabeled)' so error formatters can print them", () => {
    // Triage signal: if a real-world manifest arrives with an ingredient
    // that's missing its active_manifest label, we still want to know it
    // existed when looking at Sentry tags.
    expect(
      requireFreshCapture({
        ingredients: [{ relationship: "parentOf" }],
      }),
    ).toEqual({ parentLabels: ["(unlabeled)"], ingredientCount: 1 });
  });
});

describe("resolveParentOfIngredient", () => {
  function store(stage1: ManifestShape, stage2: ManifestShape): ManifestStoreShape {
    return {
      active_manifest: "urn:test:stage2",
      manifests: {
        "urn:test:stage1": stage1,
        "urn:test:stage2": stage2,
      },
    };
  }

  it("resolves a clean Stage 2 → Stage 1 parentOf relationship", () => {
    const s = store(
      { label: "urn:test:stage1" },
      {
        label: "urn:test:stage2",
        ingredients: [
          { active_manifest: "urn:test:stage1", relationship: "parentOf" },
        ],
      },
    );
    const active = s.manifests!["urn:test:stage2"]!;
    const result = resolveParentOfIngredient(s, active);
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.parentLabel).toBe("urn:test:stage1");
      expect(result.parent).toBe(s.manifests!["urn:test:stage1"]);
    }
  });

  it("rejects no_ingredients when the active manifest has zero ingredients", () => {
    const active: ManifestShape = { label: "urn:test:stage2", ingredients: [] };
    const result = resolveParentOfIngredient({ manifests: {} }, active);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe("no_ingredients");
      expect(result.detail).toContain("got 0");
    }
  });

  it("rejects too_many_ingredients when there are more than one", () => {
    const active: ManifestShape = {
      ingredients: [
        { active_manifest: "urn:test:a", relationship: "parentOf" },
        { active_manifest: "urn:test:b", relationship: "parentOf" },
      ],
    };
    const result = resolveParentOfIngredient({ manifests: {} }, active);
    expect(result.ok).toBe(false);
    if (!result.ok && result.reason === "too_many_ingredients") {
      expect(result.detail).toContain("got 2");
      expect(result.ingredientCount).toBe(2);
    } else {
      throw new Error("expected too_many_ingredients reason");
    }
  });

  it("rejects wrong_relationship when the single ingredient isn't parentOf", () => {
    const active: ManifestShape = {
      ingredients: [
        { active_manifest: "urn:test:a", relationship: "componentOf" },
      ],
    };
    const result = resolveParentOfIngredient({ manifests: {} }, active);
    expect(result.ok).toBe(false);
    if (!result.ok && result.reason === "wrong_relationship") {
      expect(result.detail).toContain("'parentOf'");
      expect(result.detail).toContain("'componentOf'");
      expect(result.observed).toBe("componentOf");
    } else {
      throw new Error("expected wrong_relationship reason");
    }
  });

  it("surfaces missing relationship as '(missing)' in the detail and observed fields", () => {
    const active: ManifestShape = {
      ingredients: [{ active_manifest: "urn:test:a" }],
    };
    const result = resolveParentOfIngredient({ manifests: {} }, active);
    expect(result.ok).toBe(false);
    if (!result.ok && result.reason === "wrong_relationship") {
      expect(result.observed).toBe("(missing)");
      expect(result.detail).toContain("'(missing)'");
    } else {
      throw new Error("expected wrong_relationship reason");
    }
  });

  it("rejects dangling_parent_ref when active_manifest label is absent", () => {
    const active: ManifestShape = {
      ingredients: [{ relationship: "parentOf" }],
    };
    const result = resolveParentOfIngredient({ manifests: {} }, active);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe("dangling_parent_ref");
      expect(result.detail).toContain("missing active_manifest label");
    }
  });

  it("rejects dangling_parent_ref when the label points at a non-existent manifest", () => {
    const active: ManifestShape = {
      ingredients: [
        { active_manifest: "urn:test:does-not-exist", relationship: "parentOf" },
      ],
    };
    const result = resolveParentOfIngredient(
      { manifests: { "urn:test:other": {} } },
      active,
    );
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.reason).toBe("dangling_parent_ref");
      expect(result.detail).toContain("urn:test:does-not-exist");
    }
  });
});

describe("attestation envelope labels", () => {
  it("constants match the wire labels emitted by the native modules", () => {
    // String pin: these literals are part of the C2PA assertion label
    // namespace contract — native/ emits them on the
    // device, and verifier/src/attestation/{apple,play_integrity}.ts
    // import them from this package.
    expect(APP_ATTEST_LABEL).toBe("org.realreel.app_attest");
    expect(PLAY_INTEGRITY_LABEL).toBe("org.realreel.play_integrity");
  });
});

describe("isTimestampUpdateManifest", () => {
  const actions = (...names: string[]) => ({
    label: "c2pa.actions.v2",
    data: { actions: names.map((action) => ({ action })) },
  });
  const stamp = { label: "c2pa.time-stamp", data: { "urn:capture": "token" } };
  const parent = { active_manifest: "urn:capture", relationship: "parentOf" };
  const update: ManifestShape = {
    signature_info: { issuer: "Whole Earth Labs LLC", common_name: "RealReel Android" },
    assertions: [actions("c2pa.opened"), stamp],
    ingredients: [parent],
  };
  const web = { issuer: "Whole Earth Labs LLC", common_name: "RealReel Web" };
  const pixel = { issuer: "Google LLC", common_name: "Pixel Camera" };

  it("matches what the app adds to an offline capture", () => {
    expect(isTimestampUpdateManifest(update)).toBe(true);
  });

  it.each<[string, Partial<ManifestShape>]>([
    ["no timestamp", { assertions: [actions("c2pa.opened")] }],
    ["no ingredient, as a capture has", { ingredients: [] }],
    ["a second ingredient", { ingredients: [parent, parent] }],
    ["an ingredient that isn't its parent", { ingredients: [{ ...parent, relationship: "componentOf" }] }],
    ["an edit", { assertions: [actions("c2pa.opened", "c2pa.resized.proportional"), stamp] }],
    ["an upload's attestation", { assertions: [actions("c2pa.opened"), stamp, { label: APP_ATTEST_LABEL }] }],
    ["an upload's details", { assertions: [actions("c2pa.opened"), stamp, { label: "org.realreel.upload" }] }],
    ["only a malformed assertion", { assertions: [null as never] }],
    ["the web-signer's certificate", { signature_info: web }],
    ["a camera's certificate", { signature_info: pixel }],
    ["no signer", { signature_info: undefined }],
    ["nothing at all", { assertions: undefined, ingredients: undefined }],
  ])("does not match one with %s", (_, changes) => {
    expect(isTimestampUpdateManifest({ ...update, ...changes })).toBe(false);
  });
});
