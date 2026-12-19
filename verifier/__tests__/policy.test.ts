// Actions-allowlist + structural policy enforcement.
//
// Tests the policy layered on top of c2pa-rs's cryptographic checks:
//   - RealReel Stage 1 (parent): no ingredients, only c2pa.created.
//   - RealReel Stage 2 (active): exactly one parentOf ingredient,
//     actions ⊆ upload allowlist.
//
// One real-world test: the user's Google-Photos-edited Pixel JPEG
// (pixel-edited.jpg) gets rejected end-to-end. The rest are synthetic
// manifests against verifyRealReel directly so each rejection path is
// exercised in isolation.

import { describe, it, expect, vi, beforeEach } from "vitest";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

vi.mock("../src/db.js", () => {
  const lookupSigningKeyRevocation = vi.fn();
  // attestationRequired test cases happy-path through the nonce burn, so
  // the policy tests need the consume RPC mocked. The non-attestation
  // tests reset this between cases via beforeEach.
  const consumeAndRecordAttestation = vi.fn().mockResolvedValue(undefined);
  const pingDb = vi.fn();
  return {
    lookupSigningKeyRevocation,
    consumeAndRecordAttestation,
    pingDb,
    initDb: vi.fn(),
    closeDbPool: vi.fn(),
    // The default VerifierDatastore the profile / attestation consumers fall
    // back to when no adapter is injected. Delegates to the same spies so the
    // existing `vi.mocked(lookupSigningKeyRevocation)` assertions stay valid.
    postgresAdapter: {
      lookup: lookupSigningKeyRevocation,
      burn: consumeAndRecordAttestation,
      ping: pingDb,
    },
  };
});

import { verify } from "../src/verify.js";
import { verifyRealReel } from "../src/profiles/realreel.js";
import { loadTrustConfig } from "../src/trust/loader.js";
import { makeTrustSourceResolver } from "../src/trust/dispatcher.js";
import { lookupSigningKeyRevocation } from "../src/db.js";
import { VerifyErrorCode } from "../src/errors.js";
import type { ManifestStoreShape } from "../src/c2pa-shape.js";

const trustSourcesPath = resolve(import.meta.dirname, "../trust-sources.yaml");
const trustConfig = await loadTrustConfig(trustSourcesPath);
// The REAL resolver over the repo's trust-sources.yaml — synthetic stores set
// signature_info.issuer to values the production dispatcher resolves, so these
// tests exercise the same identity matching as production.
const resolveSource = makeTrustSourceResolver(trustConfig);

const FIXTURE_USER_ID = "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa";
const STAGE_1_SERIAL = "1111111111";
const STAGE_2_SERIAL = "2222222222";
const DEVICE_SIGNER = { issuer: "Whole Earth Labs LLC", common_name: "RealReel iOS" };
const WEB_SIGNER = { issuer: "Whole Earth Labs LLC", common_name: "RealReel Web" };

beforeEach(() => {
  vi.mocked(lookupSigningKeyRevocation).mockReset();
});

// ---------------------------------------------------------------
// Real fixture: Google-Photos-edited Pixel JPEG
// ---------------------------------------------------------------

describe("Defense-layer smoke test — real edited Pixel JPEG", () => {
  // This is a SMOKE test for the multi-layer defense, not a test of
  // the policy code path in isolation. The Google-Photos-edited JPEG
  // has THREE possible rejection layers, in order of which fires first:
  //
  //   1. UNTRUSTED_ISSUER — the active manifest is signed under
  //      issuer "Google LLC" but common_name "Google Photos" (a
  //      separate Google C2PA program from Pixel). The dispatcher's
  //      commonNameMatch pin on the Pixel entry — "Pixel Camera" —
  //      refuses to route Google Photos manifests to the Pixel
  //      profile. This is the H6 fix's exact purpose: stop misrouting
  //      sibling Google programs through Pixel.
  //   2. MANIFEST_MALFORMED — if the dispatcher somehow accepted it,
  //      c2pa-rs's own `assertion.ingredient.malformed` validation
  //      would catch Google Photos' incomplete v3 ingredient assertion.
  //   3. SIGNATURE_INVALID — if both of the above somehow softened,
  //      our profile policy (ingredients-empty for the wrap-parent path)
  //      would catch it.
  //
  // Today layer 1 fires (post-H6). Pre-H6 it was layer 2. If Google ever
  // adds a "Google Photos" entry to TRUSTED_ISSUERS, this test's first
  // bucket goes away and layer 2 takes over again. All three are correct
  // rejections — the test asserts ANY of them, not a specific one.
  //
  // The realreel policy path itself is exercised by the synthetic
  // RealReel tests below — those drive ManifestStoreShape values directly
  // into verifyRealReel, bypassing c2pa-rs's validation. They carry the
  // load for actual policy coverage.
  it("rejects end-to-end with code from one of three defense layers", async () => {
    const editedBytes = await readFile(
      resolve(import.meta.dirname, "fixtures/pixel-edited.jpg"),
    );
    let caught: unknown;
    try {
      await verify({
        assetBytes: editedBytes,
        mimeType: "image/jpeg",
        expectedUserId: FIXTURE_USER_ID,
        trustConfig,
        declaredLocation: "precise",
      });
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeDefined();
    const code = (caught as { code?: string })?.code;
    // Log which layer fired — useful for future diagnostic when this
    // test eventually changes behavior.
    console.log(
      `[defense-layer-smoke] real edited Pixel rejected via ${code} layer`,
    );
    expect([
      VerifyErrorCode.UNTRUSTED_ISSUER, // dispatcher CN pin (current, post-H6)
      VerifyErrorCode.MANIFEST_MALFORMED, // c2pa-rs validation (pre-H6 / fallback)
      VerifyErrorCode.SIGNATURE_INVALID, // our policy (if both above soften)
    ]).toContain(code);
  });
});

// ---------------------------------------------------------------
// Synthetic RealReel Stage 1 policy
// ---------------------------------------------------------------

type StageAttestation =
  | { kind: "app_attest"; data?: Record<string, string> }
  | { kind: "play_integrity"; data?: Record<string, string> };

const DEFAULT_APP_ATTEST_DATA = {
  keyId: "appAttestKey-base64==",
  challenge: "challengeNonce-base64==",
  assertion: "assertionCbor-base64==",
  platform: "ios",
};

const DEFAULT_PLAY_INTEGRITY_DATA = {
  challenge: "challengeNonce-base64==",
  // 400-char opaque base64url-alphabet filler that clears the
  // structural validator's MIN_TOKEN_LENGTH=300 bound. Standard
  // Integrity API tokens are opaque single-segment strings (no dot
  // separators in observed output); see attestation-play-integrity.test.ts
  // VALID_TOKEN for the empirical pinning + 2026-05-18 fix history.
  token: "A".repeat(400),
  platform: "android",
};

/** Recorded sign-time verdict knob for the Stage-2 parent ingredient — the
 *  shapes mirror what photo-attest's addIngredient records (empirically
 *  pinned against realreel-uploaded.jpg / pixel-uploaded.jpg). */
type RecordedBinding = "clean" | "mismatch" | "match_missing" | "absent";

function recordedResultsFor(
  recorded: RecordedBinding,
  matchCode: string,
): object | undefined {
  switch (recorded) {
    case "clean":
      return {
        validation_results: {
          activeManifest: {
            success: [
              { code: "signingCredential.trusted" },
              { code: "claimSignature.validated" },
              { code: matchCode },
            ],
            informational: [],
            failure: [],
          },
        },
      };
    case "mismatch":
      return {
        validation_results: {
          activeManifest: {
            success: [{ code: "claimSignature.validated" }],
            informational: [],
            failure: [
              { code: matchCode.replace(/\.match$/, ".mismatch") },
            ],
          },
        },
      };
    case "match_missing":
      return {
        validation_results: {
          activeManifest: {
            success: [{ code: "claimSignature.validated" }],
            informational: [],
            failure: [],
          },
        },
      };
    case "absent":
      return undefined;
  }
}

function makeRealReelStore(opts: {
  stage1?: {
    ingredients?: Array<{ active_manifest?: string; relationship?: string }>;
    actions?: string[];
    attestation?: StageAttestation | null;
    /** Capture signature identity. Defaults to the RealReel v2 leaf subject
     *  the production dispatcher resolves; tests override to exercise the
     *  parent trust-source gate (e.g. an unmatchable public-CA identity). */
    issuer?: string | null;
    commonName?: string;
    /** Capture hard-binding assertion label. Default c2pa.hash.data (photo);
     *  "c2pa.hash.bmff.v3" for video cases; null = no binding at all. */
    bindingLabel?: string | null;
  };
  stage2?: {
    ingredients?: Array<{ active_manifest?: string; relationship?: string }>;
    actions?: string[];
    attestation?: StageAttestation | null;
    /** Sign-time binding verdict recorded on the parent ingredient. */
    recordedBinding?: RecordedBinding;
  };
}): unknown {
  // Defaults match the canonical RealReel manifest shape (verified
  // against __tests__/fixtures/realreel-uploaded.jpg, Pixel 10 capture):
  //   Stage 1: [c2pa.created]
  //   Stage 2: [c2pa.opened, c2pa.resized.proportional, c2pa.transcoded]
  // Tests override either array to exercise rejection paths.
  const stage1Actions = opts.stage1?.actions ?? ["c2pa.created"];
  const stage2Actions = opts.stage2?.actions ?? [
    "c2pa.opened",
    "c2pa.resized.proportional",
    "c2pa.transcoded",
  ];
  const bindingLabel =
    opts.stage1?.bindingLabel === undefined
      ? "c2pa.hash.data"
      : opts.stage1.bindingLabel;
  const matchCode = bindingLabel?.startsWith("c2pa.hash.bmff")
    ? "assertion.bmffHash.match"
    : "assertion.dataHash.match";
  const stage2Ingredients = opts.stage2?.ingredients ?? [
    {
      active_manifest: "urn:test:stage1",
      relationship: "parentOf",
      ...recordedResultsFor(opts.stage2?.recordedBinding ?? "clean", matchCode),
    },
  ];
  const stage1Assertions: Array<{ label: string; data: unknown }> = [
    {
      label: "c2pa.actions.v2",
      data: { actions: stage1Actions.map((action) => ({ action })) },
    },
  ];
  if (bindingLabel) {
    stage1Assertions.push({ label: bindingLabel, data: {} });
  }
  appendAttestationAssertion(stage1Assertions, opts.stage1?.attestation);

  const stage2Assertions: Array<{ label: string; data: unknown }> = [
    {
      label: "c2pa.actions.v2",
      data: { actions: stage2Actions.map((action) => ({ action })) },
    },
  ];
  appendAttestationAssertion(stage2Assertions, opts.stage2?.attestation);

  const stage1SignatureInfo: Record<string, unknown> = {
    cert_serial_number: STAGE_1_SERIAL,
  };
  if (opts.stage1?.issuer !== null) {
    Object.assign(stage1SignatureInfo, DEVICE_SIGNER);
    if (opts.stage1?.issuer) stage1SignatureInfo.issuer = opts.stage1.issuer;
    if (opts.stage1?.commonName) stage1SignatureInfo.common_name = opts.stage1.commonName;
  }

  return {
    active_manifest: "urn:test:stage2",
    manifests: {
      // `label` mirrors c2pa-node, which always echoes the store key onto the
      // manifest object; the content-hash anchor (buildContentIdentity) reads it.
      "urn:test:stage1": {
        label: "urn:test:stage1",
        claim_version: 2,
        signature_info: stage1SignatureInfo,
        ingredients: opts.stage1?.ingredients ?? [],
        assertions: stage1Assertions,
      },
      "urn:test:stage2": {
        label: "urn:test:stage2",
        claim_version: 2,
        signature_info: { cert_serial_number: STAGE_2_SERIAL },
        ingredients: stage2Ingredients,
        assertions: stage2Assertions,
      },
    },
    validation_status: [],
  };
}

function appendAttestationAssertion(
  target: Array<{ label: string; data: unknown }>,
  attestation: StageAttestation | null | undefined,
): void {
  if (!attestation) return;
  if (attestation.kind === "app_attest") {
    target.push({
      label: "org.realreel.app_attest",
      data: attestation.data ?? DEFAULT_APP_ATTEST_DATA,
    });
  } else {
    target.push({
      label: "org.realreel.play_integrity",
      data: attestation.data ?? DEFAULT_PLAY_INTEGRITY_DATA,
    });
  }
}

function stubBothKeysValid(): void {
  vi.mocked(lookupSigningKeyRevocation)
    .mockResolvedValueOnce({
      // Same key_id on both stages — the policy tests are not about
      // the capturer-uploader bind, so we use the production-shape
      // case (one hardware key per device, signs both stages).
      key_id: "device-hw-key",
      user_id: FIXTURE_USER_ID,
      revoked_at: null,
      cert_serial_number: STAGE_1_SERIAL,
      platform: "ios",
      public_key: Buffer.alloc(0),
      app_attest_public_key: null,
      // Ledger validity window bracketing every fixture's signature time
      // (time-stable: the ledger gate compares signature_time to these,
      // never to now).
      issued_at: "2026-05-01T00:00:00.000Z",
      expires_at: "2026-10-28T00:00:00.000Z",
    })
    .mockResolvedValueOnce({
      key_id: "device-hw-key",
      user_id: FIXTURE_USER_ID,
      revoked_at: null,
      cert_serial_number: STAGE_2_SERIAL,
      platform: "ios",
      public_key: Buffer.alloc(0),
      app_attest_public_key: null,
      // Ledger validity window bracketing every fixture's signature time
      // (time-stable: the ledger gate compares signature_time to these,
      // never to now).
      issued_at: "2026-05-01T00:00:00.000Z",
      expires_at: "2026-10-28T00:00:00.000Z",
    });
}

describe("Policy — RealReel Stage 1 (parent / capture)", () => {
  it("baseline: clean Stage 1 + Stage 2 passes", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({});
    const result = await verifyRealReel(store, "realreel", resolveSource);
    expect(result.sanitized.validation_state).toBe("trusted");
  });

  it("rejects: Stage 1 has ingredients (claims to be derived)", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({
      stage1: {
        ingredients: [
          { active_manifest: "urn:test:ancestor", relationship: "parentOf" },
        ],
      },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("Stage 1 must be a fresh capture"),
    });
  });

  it("rejects: Stage 1 has a disallowed action (c2pa.adjustedColor)", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({
      stage1: { actions: ["c2pa.created", "c2pa.adjustedColor"] },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("c2pa.adjustedColor"),
    });
  });

  it("rejects: Stage 1 has a different disallowed action (c2pa.filtered)", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({
      stage1: { actions: ["c2pa.filtered"] },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
    });
  });

  it("rejects: Stage 1 contains AI-generation action", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({
      stage1: { actions: ["c2pa.ai_generated"] },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
    });
  });
});

describe("Policy — RealReel Stage 2 (active / upload)", () => {
  it("rejects: Stage 2 has zero ingredients (looks like a single-stage)", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({ stage2: { ingredients: [] } });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("Stage 2 must have exactly one ingredient"),
    });
  });

  it("rejects: Stage 2 has two ingredients (composite or extra derivation)", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({
      stage2: {
        ingredients: [
          { active_manifest: "urn:test:stage1", relationship: "parentOf" },
          { active_manifest: "urn:test:extra", relationship: "componentOf" },
        ],
      },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("exactly one ingredient"),
    });
  });

  it("rejects: Stage 2 ingredient relationship is componentOf, not parentOf", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({
      stage2: {
        ingredients: [
          { active_manifest: "urn:test:stage1", relationship: "componentOf" },
        ],
      },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("'parentOf'"),
    });
  });

  it("rejects: Stage 2 ingredient relationship is missing entirely", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({
      stage2: {
        ingredients: [
          { active_manifest: "urn:test:stage1" }, // no relationship
        ],
      },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
    });
  });

  // c2pa.adjustedColor = an editor's action we never emit; c2pa.cropped =
  // deliberately delisted (a declared crop could conceal recapture edges).
  for (const action of ["c2pa.adjustedColor", "c2pa.cropped"]) {
    it(`rejects: Stage 2 has disallowed action (${action})`, async () => {
      stubBothKeysValid();
      const store = makeRealReelStore({
        stage2: { actions: ["c2pa.opened", action] },
      });
      await expect(
        verifyRealReel(store, "realreel", resolveSource),
      ).rejects.toMatchObject({
        code: VerifyErrorCode.SIGNATURE_INVALID,
        detail: expect.stringContaining(action),
      });
    });
  }

  // The retired pre-spec-2.4 spellings are accepted transitionally, so a build
  // in the field and the deployed verifier can disagree on the vocabulary
  // during a staged rollout. Flip these back to rejections when
  // TRANSITIONAL_RETIRED_UPLOAD_ACTIONS is deleted.
  for (const action of ["c2pa.rotated", "c2pa.resized"]) {
    it(`accepts (transitionally): Stage 2 has retired action (${action})`, async () => {
      stubBothKeysValid();
      const store = makeRealReelStore({
        stage2: { actions: ["c2pa.opened", action] },
      });
      await expect(
        verifyRealReel(store, "realreel", resolveSource),
      ).resolves.toBeDefined();
    });
  }

  it("accepts: Stage 2 with the canonical upload actions (c2pa.opened, c2pa.resized.proportional, c2pa.transcoded)", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({
      stage2: { actions: ["c2pa.opened", "c2pa.resized.proportional", "c2pa.transcoded"] },
    });
    const result = await verifyRealReel(store, "realreel", resolveSource);
    expect(result.sanitized.validation_state).toBe("trusted");
  });

  // ---- Roundtrip: every Stage2Action variant must be accepted ----
  //
  // STAGE2_USER_ACTIONS mirrors the native Stage2Action union BY HAND
  // (verifier is intentionally self-contained — no cross-package import,
  // so nothing fails automatically on a native-only edit). When you add
  // a Stage2Action variant, add it here AND to
  // REALREEL_UPLOAD_ALLOWED_ACTIONS.
  describe("Roundtrip: every Stage2Action variant accepted", () => {
    const STAGE2_USER_ACTIONS = [
      "c2pa.orientation",
      "c2pa.resized.proportional",
      "c2pa.transcoded",
      "c2pa.trimmed",
      "c2pa.redacted",
      "c2pa.edited.metadata",
    ];

    for (const action of STAGE2_USER_ACTIONS) {
      it(`accepts Stage 2 with action ${action} (plus auto-injected c2pa.opened)`, async () => {
        stubBothKeysValid();
        const store = makeRealReelStore({
          stage2: { actions: ["c2pa.opened", action] },
        });
        const result = await verifyRealReel(store, "realreel", resolveSource);
        expect(result.sanitized.validation_state).toBe("trusted");
      });
    }
  });

});

// ---------------------------------------------------------------
// Stage-2 upload-time attestation: require-mode + per-platform routing
// ---------------------------------------------------------------
//
// attestationRequired=true is the production posture: the Stage 2
// signing-key platform determines which envelope is mandatory. Missing
// the platform-matched envelope → ATTESTATION_MISSING. Cross-platform
// envelope/key combinations always reject (regardless of mode) since
// they're never produced by a correctly built client. (Stage 1 carries
// no device-health attestation — enrollment-only trust.)

function stubBothKeysWithPlatform(
  stage1Platform: string,
  stage2Platform: string,
): void {
  vi.mocked(lookupSigningKeyRevocation)
    .mockResolvedValueOnce({
      // Same key_id on both stages — the policy tests are not about
      // the capturer-uploader bind, so we use the production-shape
      // case (one hardware key per device, signs both stages).
      key_id: "device-hw-key",
      user_id: FIXTURE_USER_ID,
      revoked_at: null,
      cert_serial_number: STAGE_1_SERIAL,
      platform: stage1Platform,
      public_key: Buffer.alloc(0),
      app_attest_public_key: null,
      // Ledger validity window bracketing every fixture's signature time
      // (time-stable: the ledger gate compares signature_time to these,
      // never to now).
      issued_at: "2026-05-01T00:00:00.000Z",
      expires_at: "2026-10-28T00:00:00.000Z",
    })
    .mockResolvedValueOnce({
      key_id: "device-hw-key",
      user_id: FIXTURE_USER_ID,
      revoked_at: null,
      cert_serial_number: STAGE_2_SERIAL,
      platform: stage2Platform,
      public_key: Buffer.alloc(0),
      app_attest_public_key: null,
      // Ledger validity window bracketing every fixture's signature time
      // (time-stable: the ledger gate compares signature_time to these,
      // never to now).
      issued_at: "2026-05-01T00:00:00.000Z",
      expires_at: "2026-10-28T00:00:00.000Z",
    });
}

describe("Policy — attestationRequired strict mode", () => {
  it("rejects iOS app_attest in required mode when the enrollment-stored pubkey is missing (fail-closed)", async () => {
    // The verifier MUST verify the App Attest assertion against the
    // enrollment-stored credCert pubkey. stubBothKeysWithPlatform sets both
    // pubkey columns null (a legacy pre-credCert iOS row), so cryptoInputsForRow
    // returns null — and we reject rather than fall back to the nonce-only
    // path that would bypass the stored-pubkey check. Reaching ATTESTATION_INVALID (not
    // ATTESTATION_MISSING) also proves dispatch routed to the app_attest branch.
    stubBothKeysWithPlatform("ios", "ios");
    const store = makeRealReelStore({
      stage1: { attestation: { kind: "app_attest" } },
      stage2: { attestation: { kind: "app_attest" } },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, true),
    ).rejects.toMatchObject({ code: VerifyErrorCode.ATTESTATION_INVALID });
  });

  it("rejects iOS app_attest with a missing stored pubkey even in LENIENT mode (no nonce-only fallback)", async () => {
    // The missing-pubkey reject is NOT gated on attestationRequired: App
    // Attest verification is local ECDSA, so the warn-and-pass fallback was
    // removed for both modes. A present app_attest envelope is dispatched +
    // verified even in lenient dev (leniency only tolerates an ABSENT
    // envelope), so a null-pubkey row rejects here too.
    stubBothKeysWithPlatform("ios", "ios");
    const store = makeRealReelStore({
      stage2: { attestation: { kind: "app_attest" } },
    });
    // attestationRequired omitted → lenient (false).
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.ATTESTATION_INVALID });
  });

  it("accepts android manifest carrying play_integrity on Stage 2", async () => {
    stubBothKeysWithPlatform("android-strongbox", "android-strongbox");
    const store = makeRealReelStore({
      stage2: { attestation: { kind: "play_integrity" } },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, true),
    ).resolves.toBeDefined();
  });

  it("rejects iOS-signed manifest missing app_attest on Stage 2 as ATTESTATION_MISSING", async () => {
    stubBothKeysWithPlatform("ios", "ios");
    const store = makeRealReelStore({
      // Stage 1 lenient even in strict mode — Stage 2 carries the
      // load-bearing require check.
      stage1: { attestation: { kind: "app_attest" } },
      stage2: {},
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, true),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.ATTESTATION_MISSING,
    });
  });

  it("rejects android-signed manifest missing play_integrity on Stage 2 as ATTESTATION_MISSING", async () => {
    stubBothKeysWithPlatform("android-strongbox", "android-strongbox");
    const store = makeRealReelStore({
      stage1: { attestation: { kind: "play_integrity" } },
      stage2: {},
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, true),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.ATTESTATION_MISSING,
    });
  });

  it("accepts a manifest with no Stage 1 envelope (enrollment-only — Stage 1 ignored)", async () => {
    // Stage 1 trust is enrollment-only: a native
    // capture with no app_attest/play_integrity on Stage 1 is fine. The
    // load-bearing require check is Stage 2's attestation, present here. Uses
    // Android so the required-mode happy path doesn't need a stored App
    // Attest pubkey (Play Integrity has no stored-pubkey equivalent); the
    // iOS missing-pubkey path is covered by the fail-closed test above.
    stubBothKeysWithPlatform("android-strongbox", "android-strongbox");
    const store = makeRealReelStore({
      stage1: {},
      stage2: { attestation: { kind: "play_integrity" } },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, true),
    ).resolves.toBeDefined();
  });

  it("rejects unknown platform as ATTESTATION_INVALID (defensive)", async () => {
    stubBothKeysWithPlatform("future-platform", "future-platform");
    const store = makeRealReelStore({
      stage1: { attestation: { kind: "app_attest" } },
      stage2: { attestation: { kind: "app_attest" } },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, true),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.ATTESTATION_INVALID,
    });
  });

  it("rejects when iOS-platform key carries play_integrity (cross-platform mismatch)", async () => {
    stubBothKeysWithPlatform("ios", "ios");
    const store = makeRealReelStore({
      stage1: { attestation: { kind: "play_integrity" } },
      stage2: { attestation: { kind: "play_integrity" } },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, true),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.ATTESTATION_INVALID,
    });
  });

  it("rejects when android-platform key carries app_attest (cross-platform mismatch)", async () => {
    stubBothKeysWithPlatform("android-strongbox", "android-strongbox");
    const store = makeRealReelStore({
      stage1: { attestation: { kind: "app_attest" } },
      stage2: { attestation: { kind: "app_attest" } },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, true),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.ATTESTATION_INVALID,
    });
  });

  it("rejects when Stage 2 carries BOTH envelopes (manifest stuffing)", async () => {
    stubBothKeysWithPlatform("ios", "ios");
    // Manually construct a store with both attestation assertions on Stage 2
    // — the makeRealReelStore helper takes one or the other, so we shadow it
    // here with a direct object literal. resolveStageEnvelope rejects a
    // stage carrying both before any nonce is burned.
    const store = {
      active_manifest: "urn:test:stage2",
      manifests: {
        "urn:test:stage1": {
          label: "urn:test:stage1",
          claim_version: 2,
          signature_info: {
            cert_serial_number: STAGE_1_SERIAL,
            ...DEVICE_SIGNER,
          },
          ingredients: [],
          assertions: [
            { label: "c2pa.actions.v2", data: { actions: [{ action: "c2pa.created" }] } },
            { label: "c2pa.hash.data", data: {} },
          ],
        },
        "urn:test:stage2": {
          label: "urn:test:stage2",
          claim_version: 2,
          signature_info: { cert_serial_number: STAGE_2_SERIAL },
          ingredients: [
            {
              active_manifest: "urn:test:stage1",
              relationship: "parentOf",
              ...recordedResultsFor("clean", "assertion.dataHash.match"),
            },
          ],
          assertions: [
            {
              label: "c2pa.actions.v2",
              data: { actions: [{ action: "c2pa.opened" }, { action: "c2pa.resized.proportional" }] },
            },
            { label: "org.realreel.app_attest", data: DEFAULT_APP_ATTEST_DATA },
            { label: "org.realreel.play_integrity", data: DEFAULT_PLAY_INTEGRITY_DATA },
          ],
        },
      },
      validation_status: [],
    };
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, true),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.ATTESTATION_INVALID,
    });
  });

  // Lenient-mode (attestationRequired=false or omitted) regression guard:
  // missing envelope must continue to pass. This is what local dev relies
  // on so the verifier boots and accepts unattested manifests without
  // requiring real Google credentials.

  it("lenient mode (default): missing envelope is tolerated", async () => {
    stubBothKeysWithPlatform("ios", "ios");
    const store = makeRealReelStore({ stage1: {}, stage2: {} });
    // attestationRequired argument omitted → defaults to false.
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).resolves.toBeDefined();
  });

  it("lenient mode: cross-platform mismatch STILL rejected (mode-independent)", async () => {
    // The cross-platform check runs regardless of attestationRequired —
    // an inconsistent shape is always a sign of a misrouted token or
    // tampered build, never a normal-but-degraded state.
    stubBothKeysWithPlatform("ios", "ios");
    const store = makeRealReelStore({
      stage1: { attestation: { kind: "play_integrity" } },
      stage2: { attestation: { kind: "play_integrity" } },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, false),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.ATTESTATION_INVALID,
    });
  });
});

// ---------------------------------------------------------------
// Interposed timestamp Update Manifest walk-through
// ---------------------------------------------------------------
//
// A once-offline capture that's later TSA-drained gets an Update Manifest
// interposed between Stage-2 (upload) and Stage-1 (capture):
//   active(Stage-2) → parentOf → Update → parentOf → Stage-1 (capture)
// The Update Manifest carries a c2pa.time-stamp assertion over Stage-1's
// signature. verifyRealReel must walk PAST it to run the Stage-1 gates on the
// real capture (not on the Update Manifest, which would fail the fresh-capture
// rule). These synthetic stores drive that walk directly; what c2pa-rs does
// with the timestamp is in capture-timestamp.test.ts.

const UPDATE_SERIAL = "3333333333";

/** Build a drained-chain store: Stage-2 → Update → Stage-1. Knobs let each
 *  test break exactly one link. */
function makeDrainedStore(opts?: {
  /** Actions on the interposed Update Manifest. Default [c2pa.opened] — the
   *  real on-device shape: c2pa-rs auto-injects c2pa.opened when it
   *  incorporates the Stage-1 parent (confirmed 2026-05-28). */
  updateActions?: string[];
  /** Whether the Update Manifest carries the c2pa.time-stamp assertion.
   *  Default true (that's what marks it as an interposed Update Manifest). */
  updateHasTimestamp?: boolean;
  /** Where the Update Manifest's parentOf points. Default the real capture;
   *  override to a missing label to exercise the dangling-ref path. */
  updateParentLabel?: string;
  /** Ingredients on the true capture. Default [] (a fresh capture). */
  captureIngredients?: Array<{ active_manifest?: string; relationship?: string }>;
  /** Actions on the true capture. Default [c2pa.created]. */
  captureActions?: string[];
  /** The Update Manifest's signer. Default a RealReel one. */
  updateSigner?: { issuer: string; common_name?: string };
}): unknown {
  const updateAssertions: Array<{ label: string; data: unknown }> = [
    {
      label: "c2pa.actions.v2",
      data: {
        actions: (opts?.updateActions ?? ["c2pa.opened"]).map((action) => ({ action })),
      },
    },
  ];
  if (opts?.updateHasTimestamp ?? true) {
    updateAssertions.push({
      label: "c2pa.time-stamp",
      // HashMap<manifest_urn, token_b64> — keyed by the stamped Stage-1.
      data: { "urn:test:stage1": "ZmFrZS10c2EtdG9rZW4=" },
    });
  }

  return {
    active_manifest: "urn:test:stage2",
    manifests: {
      "urn:test:stage1": {
        label: "urn:test:stage1",
        claim_version: 2,
        signature_info: {
          cert_serial_number: STAGE_1_SERIAL,
          ...DEVICE_SIGNER,
        },
        ingredients: opts?.captureIngredients ?? [],
        assertions: [
          {
            label: "c2pa.actions.v2",
            data: {
              actions: (opts?.captureActions ?? ["c2pa.created"]).map((action) => ({
                action,
              })),
            },
          },
          { label: "c2pa.hash.data", data: {} },
        ],
      },
      "urn:test:update": {
        label: "urn:test:update",
        claim_version: 2,
        signature_info: {
          cert_serial_number: UPDATE_SERIAL,
          ...(opts?.updateSigner ?? DEVICE_SIGNER),
        },
        ingredients: [
          {
            active_manifest: opts?.updateParentLabel ?? "urn:test:stage1",
            relationship: "parentOf",
            // The drain records the capture's sign-time verdict on the UM's
            // entry — mirrors realreel-drained.jpg, where the UM→capture
            // entry carries assertion.dataHash.match. The Stage-2→UM entry
            // carries none, as app 0.1.6 recorded it (0.2.1 records a match).
            ...recordedResultsFor("clean", "assertion.dataHash.match"),
          },
        ],
        assertions: updateAssertions,
      },
      "urn:test:stage2": {
        label: "urn:test:stage2",
        claim_version: 2,
        signature_info: { cert_serial_number: STAGE_2_SERIAL },
        ingredients: [
          { active_manifest: "urn:test:update", relationship: "parentOf" },
        ],
        assertions: [
          {
            label: "c2pa.actions.v2",
            data: {
              actions: ["c2pa.opened", "c2pa.resized.proportional"].map((action) => ({ action })),
            },
          },
        ],
      },
    },
    validation_status: [],
  };
}

describe("Policy — content hash (per-profile dedup key)", () => {
  it("returns a 64-hex content hash for a valid upload", async () => {
    stubBothKeysValid();
    const result = await verifyRealReel(makeRealReelStore({}), "realreel", resolveSource);
    expect(result.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("anchors on the TRUE capture: a drained chain hashes identically to the un-drained capture", async () => {
    // makeDrainedStore interposes a timestamp Update Manifest (Stage-2 → Update
    // → Stage-1); makeRealReelStore points Stage-2 straight at Stage-1. Both
    // resolve to capture label urn:test:stage1 with no trim, so the dedup key
    // is invariant to offline-TSA drain state — the same capture uploaded
    // before vs after a drain collides.
    stubBothKeysValid();
    stubBothKeysValid();
    const undrained = await verifyRealReel(makeRealReelStore({}), "realreel", resolveSource);
    const drained = await verifyRealReel(makeDrainedStore(), "realreel", resolveSource);
    expect(drained.contentHash).toBe(undrained.contentHash);
  });

  it("a trim on the upload changes the content hash (different section = different post)", async () => {
    stubBothKeysValid();
    stubBothKeysValid();
    const whole = await verifyRealReel(makeRealReelStore({}), "realreel", resolveSource);
    const trimmed = await verifyRealReel(
      makeRealReelStore({ stage2: { actions: ["c2pa.opened", "c2pa.trimmed"] } }),
      "realreel",
      resolveSource,
    );
    expect(trimmed.contentHash).not.toBe(whole.contentHash);
  });

  it("rejects MANIFEST_MALFORMED when the capture manifest has no label", async () => {
    stubBothKeysValid();
    const store = makeRealReelStore({}) as {
      manifests: Record<string, { label?: string }>;
    };
    delete store.manifests["urn:test:stage1"].label;
    await expect(verifyRealReel(store, "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.MANIFEST_MALFORMED,
    });
  });
});

describe("Policy — claim version", () => {
  it.each([
    ["stage1", 1],
    ["stage1", undefined],
    ["update", 1],
    ["stage2", 1],
  ])("rejects a file whose %s manifest has claim version %s", async (name, claim_version) => {
    const store = makeDrainedStore() as { manifests: Record<string, { claim_version?: number }> };
    store.manifests[`urn:test:${name}`]!.claim_version = claim_version;
    await expect(verifyRealReel(store, "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.UNTRUSTED_ISSUER,
      detail: expect.stringContaining("claim version"),
    });
  });
});

describe("Policy — TSA Update Manifest walk-through", () => {
  it("happy path: a drained Stage-2 → Update → Stage-1 chain verifies trusted", async () => {
    // Only the capture + Stage-2 keys are looked up (the walk is purely
    // structural — the Update Manifest gets no DB lookup), in that order.
    stubBothKeysValid();
    const store = makeDrainedStore();
    const result = await verifyRealReel(store, "realreel", resolveSource);
    expect(result.sanitized.validation_state).toBe("trusted");
    // The Update Manifest is preserved in the sanitized store (the UI walks it).
    expect(result.sanitized.manifests["urn:test:update"]).toBeDefined();
  });

  it("does NOT walk past a genuine edited parent (no timestamp) — rejects it as the capture", async () => {
    // The inverse of the happy path: Stage-2's parent is a real EDITED manifest
    // (parentOf ingredient + c2pa.resized, NO c2pa.time-stamp) — e.g. a
    // downloaded-then-re-uploaded asset, or an external editor's re-sign. It
    // must NOT be mistaken for an interposed timestamp Update Manifest and
    // walked past; it IS the (illegitimate) Stage-1 and must be rejected. The
    // fresh-capture gate fires on it (it has an ingredient) → SIGNATURE_INVALID.
    const store = makeDrainedStore({
      updateHasTimestamp: false, // ← no c2pa.time-stamp → not an Update Manifest
      updateActions: ["c2pa.opened", "c2pa.resized.proportional"], // a real edit
    });
    await expect(verifyRealReel(store, "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("fresh capture"),
    });
  });

  it("runs the fresh-capture gate on the TRUE capture, not the Update Manifest", async () => {
    // The capture below the Update Manifest is itself derived (has an
    // ingredient) → it's not a fresh capture → reject. Proves the Stage-1
    // gate is redirected through the walk rather than hitting the Update
    // Manifest (which legitimately HAS an ingredient).
    const store = makeDrainedStore({
      captureIngredients: [
        { active_manifest: "urn:test:ancestor", relationship: "parentOf" },
      ],
    });
    await expect(verifyRealReel(store, "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("fresh capture"),
    });
  });

  it("runs the capture action allowlist on the TRUE capture", async () => {
    const store = makeDrainedStore({ captureActions: ["c2pa.created", "c2pa.resized.proportional"] });
    await expect(verifyRealReel(store, "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("Stage 1"),
    });
  });

  it("applies the Stage-1 revocation denylist to the TRUE capture key", async () => {
    // First (and only) lookup is the capture serial — return it revoked.
    vi.mocked(lookupSigningKeyRevocation).mockResolvedValueOnce({
      key_id: "device-hw-key",
      user_id: FIXTURE_USER_ID,
      revoked_at: "2026-05-01T00:00:00.000Z",
      cert_serial_number: STAGE_1_SERIAL,
      platform: "ios",
      public_key: Buffer.alloc(0),
      app_attest_public_key: null,
      // Ledger validity window bracketing every fixture's signature time
      // (time-stable: the ledger gate compares signature_time to these,
      // never to now).
      issued_at: "2026-05-01T00:00:00.000Z",
      expires_at: "2026-10-28T00:00:00.000Z",
    });
    const store = makeDrainedStore();
    await expect(verifyRealReel(store, "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.KEY_REVOKED,
    });
  });

  it("allows the auto-injected c2pa.opened on the Update Manifest", async () => {
    // The real on-device shape — c2pa-rs injects c2pa.opened when it
    // incorporates the parent. Must NOT trip the Update-Manifest allowlist.
    stubBothKeysValid();
    const store = makeDrainedStore({ updateActions: ["c2pa.opened"] });
    const result = await verifyRealReel(store, "realreel", resolveSource);
    expect(result.sanitized.validation_state).toBe("trusted");
  });

  it("rejects an Update Manifest carrying an editorial action (no edit smuggling)", async () => {
    // Realistic shape: c2pa.opened (allowed) PLUS a smuggled edit (rejected).
    const store = makeDrainedStore({ updateActions: ["c2pa.opened", "c2pa.resized.proportional"] });
    await expect(verifyRealReel(store, "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("fresh capture"),
    });
  });

  it("rejects when the Update Manifest's parent ingredient is dangling", async () => {
    const store = makeDrainedStore({ updateParentLabel: "urn:test:does-not-exist" });
    await expect(verifyRealReel(store, "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.MANIFEST_MALFORMED,
    });
  });

  it.each([
    ["a wrap-mode vendor", { issuer: "Google LLC", common_name: "Pixel Camera" }],
    ["the web-signer", WEB_SIGNER],
    ["an unknown issuer", { issuer: "Example Corp" }],
  ])("rejects an Update Manifest signed by %s", async (_, updateSigner) => {
    await expect(
      verifyRealReel(makeDrainedStore({ updateSigner }), "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("fresh capture"),
    });
  });

  it("rejects a chain of interposed Update Manifests deeper than the cap", async () => {
    // Build active → u1 → u2 → ... → u6 → stage1, each uN an Update Manifest.
    const manifests: Record<string, unknown> = {
      "urn:test:stage1": {
        claim_version: 2,
        signature_info: { cert_serial_number: STAGE_1_SERIAL },
        ingredients: [],
        assertions: [
          { label: "c2pa.actions.v2", data: { actions: [{ action: "c2pa.created" }] } },
        ],
      },
    };
    const DEPTH = 6;
    for (let i = DEPTH; i >= 1; i--) {
      const child = i === DEPTH ? "urn:test:stage1" : `urn:test:u${i + 1}`;
      manifests[`urn:test:u${i}`] = {
        claim_version: 2,
        signature_info: { cert_serial_number: `u${i}`, ...DEVICE_SIGNER },
        ingredients: [{ active_manifest: child, relationship: "parentOf" }],
        assertions: [
          { label: "c2pa.actions.v2", data: { actions: [] } },
          { label: "c2pa.time-stamp", data: { [child]: "ZmFrZQ==" } },
        ],
      };
    }
    manifests["urn:test:stage2"] = {
      claim_version: 2,
      signature_info: { cert_serial_number: STAGE_2_SERIAL },
      ingredients: [{ active_manifest: "urn:test:u1", relationship: "parentOf" }],
      assertions: [
        { label: "c2pa.actions.v2", data: { actions: [{ action: "c2pa.opened" }] } },
      ],
    };
    const store = {
      active_manifest: "urn:test:stage2",
      manifests,
      validation_status: [],
    };
    await expect(verifyRealReel(store, "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.SIGNATURE_INVALID,
      detail: expect.stringContaining("depth"),
    });
  });
});

// ---------------------------------------------------------------
// Stage 1 trust source + hard binding (the wrap-mode tamper gates)
// ---------------------------------------------------------------
//
// Background: an edited capture keeps a perfectly valid claim SIGNATURE —
// editing bytes breaks only the hard BINDING, and the parent's original
// bytes never reach the server. These gates consume the sign-time verdict
// photo-attest records into the Stage-2 c2pa.ingredient.v3 assertion
// (see trust-core policies/binding.ts) and make wrap_parent_only a real,
// enforced role for the parent's trust source.

/** Wrap-mode stubs: Stage-1 serial NOT in the ledger (a Pixel cert was never
 *  enrolled — denylist skip), Stage-2 enrolled + valid. */
function stubWrapKeys(): void {
  vi.mocked(lookupSigningKeyRevocation)
    .mockResolvedValueOnce(null)
    .mockResolvedValueOnce({
      key_id: "device-hw-key",
      user_id: FIXTURE_USER_ID,
      revoked_at: null,
      cert_serial_number: STAGE_2_SERIAL,
      platform: "ios",
      public_key: Buffer.alloc(0),
      app_attest_public_key: null,
      issued_at: "2026-05-01T00:00:00.000Z",
      expires_at: "2026-10-28T00:00:00.000Z",
    });
}

const PIXEL_STAGE1 = {
  issuer: "Google LLC",
  commonName: "Pixel Camera",
};

describe("Policy — Stage 1 trust source (wrap_parent_only made real)", () => {
  it("accepts a clean Pixel wrap parent (photo)", async () => {
    stubWrapKeys();
    const store = makeRealReelStore({ stage1: { ...PIXEL_STAGE1 } });
    const result = await verifyRealReel(store, "realreel", resolveSource);
    expect(result.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("rejects UNTRUSTED_ISSUER when the parent's identity matches no trust source (pooled-anchor hole)", async () => {
    // A cert chaining to a pooled TSA root (DigiCert / SSL.com) passes
    // c2pa-rs chain validation but must fail HERE: its identity matches no
    // TRUSTED_ISSUERS entry.
    const store = makeRealReelStore({
      stage1: { issuer: "DigiCert Inc" },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.UNTRUSTED_ISSUER });
  });

  it("rejects UNTRUSTED_ISSUER when the parent's organization merely contains a trusted one", async () => {
    // A pooled public CA issues real certs to any organization it vets, so a
    // lookalike name must not pass as a RealReel or Pixel capture.
    for (const stage1 of [
      { issuer: "New Whole Earth Labs LLC", commonName: "RealReel iOS" },
      { issuer: "RealReel Media LLC", commonName: "RealReel iOS" },
      { issuer: "NotGoogle LLC", commonName: "Pixel Camera" },
    ]) {
      await expect(
        verifyRealReel(makeRealReelStore({ stage1 }), "realreel", resolveSource),
      ).rejects.toMatchObject({ code: VerifyErrorCode.UNTRUSTED_ISSUER });
    }
  });

  it("rejects UNTRUSTED_ISSUER when a Google-LLC parent lacks the Pixel Camera CN pin", async () => {
    // Sibling Google programs (Photos, Drive) must not qualify as capture
    // sources — same commonNameMatch pin the active-manifest dispatch uses.
    const store = makeRealReelStore({
      stage1: { issuer: "Google LLC", commonName: "Google Photos" },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.UNTRUSTED_ISSUER });
  });

  it("rejects MANIFEST_MALFORMED when the capture has no issuer at all", async () => {
    const store = makeRealReelStore({ stage1: { issuer: null } });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.MANIFEST_MALFORMED });
  });
});

describe("Policy — Stage 1 hard binding (recorded sign-time verdict)", () => {
  it("rejects PARENT_BINDING_FAILED for a tampered Pixel photo wrap (recorded mismatch)", async () => {
    // THE headline case: bytes edited after capture, manifest intact and
    // chain-valid. Only the recorded binding verdict catches it.
    const store = makeRealReelStore({
      stage1: { ...PIXEL_STAGE1 },
      stage2: { recordedBinding: "mismatch" },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.PARENT_BINDING_FAILED });
  });

  it("rejects PARENT_BINDING_FAILED when the recorded verdict is absent (fail-closed)", async () => {
    const store = makeRealReelStore({
      stage1: { ...PIXEL_STAGE1 },
      stage2: { recordedBinding: "absent" },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.PARENT_BINDING_FAILED });
  });

  it("rejects PARENT_BINDING_FAILED when the positive match proof is missing", async () => {
    const store = makeRealReelStore({
      stage1: { ...PIXEL_STAGE1 },
      stage2: { recordedBinding: "match_missing" },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.PARENT_BINDING_FAILED });
  });

  it("rejects a tampered RealReel-camera VIDEO (own-camera bmff is enforced regardless of the wrap gate)", async () => {
    const store = makeRealReelStore({
      stage1: { bindingLabel: "c2pa.hash.bmff.v3" },
      stage2: { recordedBinding: "mismatch" },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.PARENT_BINDING_FAILED });
  });

  it("accepts a label-less capture with a clean data record — c2pa-rs hides c2pa.hash.data from Reader JSON", async () => {
    // Mirrors realreel-uploaded.jpg: the JPEG capture manifest surfaces NO
    // hash assertion label; the family defaults to "data" and the recorded
    // assertion.dataHash.match is still required (and present here).
    stubBothKeysValid();
    const store = makeRealReelStore({ stage1: { bindingLabel: null } });
    const result = await verifyRealReel(store, "realreel", resolveSource);
    expect(result.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("accepts a clean Pixel VIDEO wrap (bmff) — the supported path keeps working", async () => {
    stubWrapKeys();
    const store = makeRealReelStore({
      stage1: { ...PIXEL_STAGE1, bindingLabel: "c2pa.hash.bmff.v3" },
      stage2: { recordedBinding: "clean" },
    });
    const result = await verifyRealReel(store, "realreel", resolveSource);
    expect(result.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("rejects a wrap-mode Pixel VIDEO with a recorded bmff mismatch — enforcement is unconditional", async () => {
    // c2pa-rs signers below 0.91 record this for genuine Pixel videos too; no
    // exemption.
    const store = makeRealReelStore({
      stage1: { ...PIXEL_STAGE1, bindingLabel: "c2pa.hash.bmff.v3" },
      stage2: { recordedBinding: "mismatch" },
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.PARENT_BINDING_FAILED });
  });
});

describe("Policy — recorded ingredient results", () => {
  const ING_LABEL = "c2pa.ingredient.v3";
  const ING_URI = `self#jumbf=/c2pa/urn:test:stage2/c2pa.assertions/${ING_LABEL}`;
  const CAPTURE_SIGNATURE = "self#jumbf=/c2pa/urn:test:stage1/c2pa.signature";

  /** The clean native store with `codes` as the parent's recorded failures;
   *  `liveTrusted` adds the verifier's own trust in the parent. */
  function recording(
    codes: string[],
    liveTrusted = false,
    stage1?: { issuer: string; commonName: string },
  ): ManifestStoreShape {
    const store = makeRealReelStore(stage1 ? { stage1 } : {}) as ManifestStoreShape;
    const ingredient = store.manifests!["urn:test:stage2"]!.ingredients![0]!;
    ingredient.label = ING_LABEL;
    ingredient.validation_results!.activeManifest!.failure = codes.map((code) => ({
      code,
      url: CAPTURE_SIGNATURE,
      explanation: "uploader-authored text",
    }));
    if (liveTrusted) {
      store.validation_results = {
        ingredientDeltas: [
          {
            ingredientAssertionURI: ING_URI,
            validationDeltas: { success: [{ code: "signingCredential.trusted", url: CAPTURE_SIGNATURE }] },
          },
        ],
      };
    }
    return store;
  }

  it("rejects a recorded untrusted the verifier doesn't clear, without echoing its explanation", async () => {
    await expect(
      verifyRealReel(recording(["signingCredential.untrusted"]), "realreel", resolveSource),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.UNTRUSTED_ISSUER,
      detail: expect.not.stringContaining("uploader-authored"),
    });
  });

  it("accepts it when the verifier trusts the parent", async () => {
    stubBothKeysValid();
    const store = recording(["signingCredential.untrusted", "signingCredential.expired"], true);
    const result = await verifyRealReel(store, "realreel", resolveSource);
    expect(result.contentHash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("rejects a recorded revocation on a trusted wrap parent before the online re-check", async () => {
    const readWithOcsp = vi.fn();
    const store = recording(["signingCredential.ocsp.revoked"], true, {
      issuer: "Google LLC",
      commonName: "Pixel Camera",
    });
    await expect(
      verifyRealReel(store, "realreel", resolveSource, undefined, false, undefined, undefined, readWithOcsp),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.UNTRUSTED_ISSUER,
      category: "ocsp",
      detail: "signingCredential.ocsp.revoked",
    });
    expect(readWithOcsp).not.toHaveBeenCalled();
  });

  // The app keys its "can no longer be verified" copy off this exact detail.
  it.each([
    [["signingCredential.expired"]],
    [["signingCredential.untrusted", "signingCredential.expired"]],
  ])("marks a recorded expiry as the capture's, not this upload's: %j", async (codes) => {
    await expect(verifyRealReel(recording(codes), "realreel", resolveSource)).rejects.toMatchObject({
      code: VerifyErrorCode.CERT_EXPIRED,
      detail: "capture: signingCredential.expired",
    });
  });

  it("keeps a recorded revocation ahead of a recorded expiry, unmarked", async () => {
    await expect(
      verifyRealReel(
        recording(["signingCredential.expired", "signingCredential.ocsp.revoked"]),
        "realreel",
        resolveSource,
      ),
    ).rejects.toMatchObject({
      code: VerifyErrorCode.UNTRUSTED_ISSUER,
      category: "ocsp",
      detail: "signingCredential.ocsp.revoked",
    });
  });

  it("reads the Update Manifest's record of the capture on a drained chain", async () => {
    const store = makeDrainedStore() as ManifestStoreShape;
    store.manifests!["urn:test:update"]!.ingredients![0]!.validation_results!.activeManifest!.failure =
      [{ code: "signingCredential.untrusted", url: CAPTURE_SIGNATURE }];
    await expect(
      verifyRealReel(store, "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.UNTRUSTED_ISSUER });
  });
});

// ---------------------------------------------------------------
// Uploads signed by the web-signer
// ---------------------------------------------------------------

describe("Policy — web uploads", () => {
  const CHALLENGE = "c2luZ2xlLXVzZS1jaGFsbGVuZ2U=";
  type StoreOptions = Parameters<typeof makeRealReelStore>[0];

  /** A web upload of a clean Pixel photo, changed by `options`. */
  function webStore(options: StoreOptions = {}, data: object | null = { challenge: CHALLENGE }) {
    const store = makeRealReelStore({ stage1: PIXEL_STAGE1, ...options }) as ManifestStoreShape;
    if (data) {
      store.manifests!["urn:test:stage2"]!.assertions!.push({ label: "org.realreel.web_upload", data });
    }
    return store;
  }

  const recordedFailure = (code: string) => {
    const store = webStore();
    const recorded = store.manifests!["urn:test:stage2"]!.ingredients![0]!.validation_results!;
    recorded.activeManifest!.failure = [{ code }];
    return store;
  };

  const webRow = {
    key_id: "web-key",
    user_id: null,
    revoked_at: null as string | null,
    cert_serial_number: STAGE_2_SERIAL,
    platform: "web",
    public_key: null,
    app_attest_public_key: null,
    issued_at: "2026-05-01T00:00:00.000Z",
    expires_at: "2026-10-28T00:00:00.000Z",
  };
  const revoked = { ...webRow, revoked_at: "2026-06-01T00:00:00.000Z" };

  /** Runs the profile as verify() does for a web upload, attestation required. */
  function verifyWeb(
    store: ManifestStoreShape,
    {
      rows = { [STAGE_2_SERIAL]: webRow } as Record<string, typeof webRow>,
      burnWebUpload = vi.fn(async () => {}),
      online = undefined as ManifestStoreShape | undefined,
    } = {},
  ) {
    const datastore = {
      lookup: async (serial: string) => rows[serial] ?? null,
      burn: async () => {
        throw new Error("a web upload has no device attestation to burn");
      },
      burnWebUpload,
      ping: async () => {},
    };
    const result = verifyRealReel(
      store, "realreel-web", resolveSource, undefined, true, datastore, undefined,
      online && (async () => online), FIXTURE_USER_ID,
    );
    return { result, burnWebUpload };
  }

  it("burns the posting user's challenge and doesn't store it", async () => {
    const { result, burnWebUpload } = verifyWeb(webStore());
    const { sanitized } = await result;
    expect(sanitized.trust_source).toBe("realreel-web");
    expect(JSON.stringify(sanitized)).not.toContain(CHALLENGE);
    expect(burnWebUpload.mock.calls).toEqual([[CHALLENGE, FIXTURE_USER_ID]]);
  });

  it("rejects ATTESTATION_REPLAY when the challenge can't be burned, and passes other failures on", async () => {
    const failing = (message: string) =>
      verifyWeb(webStore(), { burnWebUpload: vi.fn().mockRejectedValue(new Error(message)) }).result;
    await expect(failing("attestation_challenge_unavailable: used")).rejects.toMatchObject({
      code: VerifyErrorCode.ATTESTATION_REPLAY,
    });
    await expect(failing("connection refused")).rejects.toThrow(/^connection refused$/);
  });

  it.each<[string, VerifyErrorCode, ManifestStoreShape]>([
    ["signed by an unknown issuer", VerifyErrorCode.UNTRUSTED_ISSUER, webStore({ stage1: { issuer: "Example Corp" } })],
    [
      "signed by the web-signer itself",
      VerifyErrorCode.UNTRUSTED_ISSUER,
      webStore({ stage1: { issuer: WEB_SIGNER.issuer, commonName: WEB_SIGNER.common_name } }),
    ],
    [
      "whose pixels changed after signing",
      VerifyErrorCode.PARENT_BINDING_FAILED,
      webStore({ stage2: { recordedBinding: "mismatch" } }),
    ],
    [
      "derived from another file",
      VerifyErrorCode.SIGNATURE_INVALID,
      webStore({
        stage1: { ...PIXEL_STAGE1, ingredients: [{ active_manifest: "urn:test:other", relationship: "parentOf" }] },
      }),
    ],
    [
      "that declares an edit",
      VerifyErrorCode.SIGNATURE_INVALID,
      webStore({ stage1: { ...PIXEL_STAGE1, actions: ["c2pa.created", "c2pa.adjustedColor"] } }),
    ],
    [
      "the web-signer didn't trust",
      VerifyErrorCode.UNTRUSTED_ISSUER,
      recordedFailure("signingCredential.untrusted"),
    ],
    [
      "whose certificate the web-signer saw revoked",
      VerifyErrorCode.UNTRUSTED_ISSUER,
      recordedFailure("signingCredential.ocsp.revoked"),
    ],
  ])("rejects a capture %s", async (_, code, store) => {
    const { result, burnWebUpload } = verifyWeb(store);
    await expect(result).rejects.toMatchObject({ code });
    expect(burnWebUpload).not.toHaveBeenCalled();
  });

  it("rejects a capture whose certificate is revoked, by its vendor or in the ledger", async () => {
    const online = webStore();
    online.validation_status = [{ code: "signingCredential.ocsp.revoked" }];
    const byVendor = verifyWeb(webStore(), { online });
    await expect(byVendor.result).rejects.toMatchObject({ category: "ocsp" });

    const inLedger = verifyWeb(webStore({ stage1: {} }), {
      rows: { [STAGE_1_SERIAL]: revoked, [STAGE_2_SERIAL]: webRow },
    });
    await expect(inLedger.result).rejects.toMatchObject({
      code: VerifyErrorCode.KEY_REVOKED,
      detail: expect.stringContaining("capture key"),
    });
    for (const { burnWebUpload } of [byVendor, inLedger]) expect(burnWebUpload).not.toHaveBeenCalled();
  });

  it.each<[string, VerifyErrorCode, ManifestStoreShape, Record<string, typeof webRow>?]>([
    ["no challenge", VerifyErrorCode.ATTESTATION_MISSING, webStore({}, null)],
    ["a malformed challenge", VerifyErrorCode.ATTESTATION_MISSING, webStore({}, { challenge: 1 })],
    ["a certificate the ledger doesn't have", VerifyErrorCode.KEY_NOT_FOUND, webStore(), {}],
    ["a revoked certificate", VerifyErrorCode.KEY_REVOKED, webStore(), { [STAGE_2_SERIAL]: revoked }],
    [
      "a certificate recorded for a device",
      VerifyErrorCode.ATTESTATION_INVALID,
      webStore(),
      { [STAGE_2_SERIAL]: { ...webRow, platform: "ios" } },
    ],
  ])("rejects an upload with %s", async (_, code, store, rows) => {
    const { result, burnWebUpload } = verifyWeb(store, { rows });
    await expect(result).rejects.toMatchObject({ code });
    expect(burnWebUpload).not.toHaveBeenCalled();
  });

  it("rejects a device upload whose certificate is recorded as the web-signer's", async () => {
    stubBothKeysWithPlatform("ios", "web");
    await expect(
      verifyRealReel(makeRealReelStore({}), "realreel", resolveSource),
    ).rejects.toMatchObject({ code: VerifyErrorCode.ATTESTATION_INVALID });
  });
});
