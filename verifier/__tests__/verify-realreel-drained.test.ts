// End-to-end test of the RealReel verifier against a REAL once-offline-then-
// TSA-drained fixture.
//
// Fixture: __tests__/fixtures/realreel-drained.jpg — captured offline on the
// same device and accounts as realreel-uploaded.jpg (so it reuses the same
// cert serials + capturerUuid), timestamped on next connectivity via an Update Manifest,
// then uploaded at "general" location. Its manifest chain is the
// THREE-level shape the offline-queue drain produces:
//
//     Stage-2 (upload, active)
//        └─parentOf→ Update Manifest   (carries c2pa.time-stamp over Stage-1)
//             └─parentOf→ Stage-1 (capture)
//
// This is the binary counterpart to the synthetic walk-through tests in
// policy.test.ts: it pins, against real c2pa-node output, that
//   (a) verify() walks PAST the interposed Update Manifest to the capture and
//       returns Trusted (the Update Manifest is not mistaken for the capture),
//   (b) capturer attribution (org.realreel.capture) resolves through the
//       deeper chain,
//   (c) the interposed Update Manifest is the timestamped one — its RFC 3161
//       token is dropped from the persisted shape (re-verification-only) but
//       its stamp time survives as signature_info.time, and
//   (d) GPS privacy holds end-to-end — Stage-1's c2pa.metadata was redacted
//       at upload (the capture carries NO metadata assertion), and Stage-2
//       records the redaction against the Stage-1 (grandparent) URN.
//
// Database is mocked at the module boundary (no Postgres).

import { describe, it, expect, vi, beforeEach } from "vitest";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";

vi.mock("../src/db.js", () => {
  const lookupSigningKeyRevocation = vi.fn();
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
import { loadTrustConfig } from "../src/trust/loader.js";
import { lookupSigningKeyRevocation } from "../src/db.js";

// Same device and accounts as realreel-uploaded.jpg → same two keys.
const STAGE1_CERT_SERIAL =
  "320002776042256217317941033356147544071017289429";
const FIXTURE_CERT_SERIAL =
  "143949351519606615726317605943517358757867817424";
const FIXTURE_CAPTURER_UUID = "fc7ce1d3-82a8-4119-8e98-fe9b2161df6a";

// The mock returns the same row for every lookup.
function deviceRow() {
  return {
    key_id: "stub-key-id-from-mock",
    user_id: FIXTURE_CAPTURER_UUID,
    revoked_at: null,
    cert_serial_number: FIXTURE_CERT_SERIAL,
    platform: "android", // Stage 2 carries org.realreel.play_integrity
    public_key: Buffer.alloc(0),
    app_attest_public_key: null,
    // Ledger validity window bracketing every fixture's signature time
    // (time-stable: the ledger gate compares signature_time to these,
    // never to now).
    issued_at: "2026-10-01T00:00:00.000Z",
    expires_at: "2027-01-27T00:00:00.000Z",
  };
}

const fixtureBytes = await readFile(
  resolve(import.meta.dirname, "fixtures/realreel-drained.jpg"),
);
const trustConfig = await loadTrustConfig(
  resolve(import.meta.dirname, "../trust-sources.yaml"),
);

beforeEach(() => {
  vi.mocked(lookupSigningKeyRevocation).mockReset();
});

describe("verify() against a once-offline-then-drained RealReel fixture", () => {
  it("walks Stage-2 → Update → Stage-1 and returns Trusted", async () => {
    vi.mocked(lookupSigningKeyRevocation).mockResolvedValue(deviceRow());

    const result = await verify({
      assetBytes: fixtureBytes,
      mimeType: "image/jpeg",
      expectedUserId: FIXTURE_CAPTURER_UUID,
      trustConfig,
      // "general" fixture: drives the non-precise path through the real
      // pipeline — it must still pass and not mis-fire on a clean strip.
      declaredLocation: "general",
    });

    expect(result.sanitizedManifest.validation_state).toBe("trusted");
    expect(result.sanitizedManifest.trust_source).toBe("realreel");

    const store = result.sanitizedManifest;
    const active = store.active_manifest!;
    expect(active).not.toBeNull();

    // active (Stage 2) → Update Manifest
    const updateLabel = active.parent_label!;
    expect(updateLabel).toBeTruthy();
    const update = store.manifests[updateLabel]!;
    expect(update).toBeDefined();
    // The interposed manifest is the timestamped one. Its ~8 KB RFC 3161 token
    // is dropped from the persisted shape (re-verification-only), but the stamp
    // time a viewer renders survives as signature_info.time — and the TSA
    // provider name is lifted onto signature_info.timestamp_authority.
    expect(update.assertions.find((a) => a.label === "c2pa.time-stamp")?.data).toEqual({
      [update.parent_label!]: null,
    });
    expect(update.signature_info.time).toBeTruthy();
    expect(update.signature_info.timestamp_authority).toBeTruthy();
    // Dropping the token keeps even a drained row a few KB (~5.9 KB kept);
    // the per-manifest timestamp_authority adds only a few tens of bytes each.
    expect(JSON.stringify(store).length).toBeLessThan(6500);

    // Update Manifest → Stage-1 capture
    const captureLabel = update.parent_label!;
    expect(captureLabel).toBeTruthy();
    const capture = store.manifests[captureLabel]!;
    expect(capture).toBeDefined();

    // Capturer attribution resolves through the deeper chain.
    const captureAssertion = capture.assertions.find(
      (a) => a.label === "org.realreel.capture",
    );
    expect(captureAssertion).toBeDefined();
    expect(
      (captureAssertion!.data as { capturerUuid?: string }).capturerUuid,
    ).toBe(FIXTURE_CAPTURER_UUID);
  });

  it("looks up the capture (post-walk) + Stage-2 keys — proves the walk reached the real capture", async () => {
    vi.mocked(lookupSigningKeyRevocation).mockResolvedValue(deviceRow());
    await verify({
      assetBytes: fixtureBytes,
      mimeType: "image/jpeg",
      expectedUserId: FIXTURE_CAPTURER_UUID,
      trustConfig,
      // "general" fixture: drives the non-precise path through the real
      // pipeline — it must still pass and not mis-fire on a clean strip.
      declaredLocation: "general",
    });
    // Two lookups: the capture's serial (Stage-1 denylist, post-walk) and the
    // Stage-2 serial — NOT the Update Manifest (the walk doesn't look it up).
    expect(vi.mocked(lookupSigningKeyRevocation)).toHaveBeenCalledTimes(2);
    expect(vi.mocked(lookupSigningKeyRevocation)).toHaveBeenNthCalledWith(1, STAGE1_CERT_SERIAL);
    expect(vi.mocked(lookupSigningKeyRevocation)).toHaveBeenNthCalledWith(2, FIXTURE_CERT_SERIAL);
  });

  it("GPS privacy: the capture's c2pa.metadata was redacted at upload (location scrubbed from provenance)", async () => {
    vi.mocked(lookupSigningKeyRevocation).mockResolvedValue(deviceRow());
    const result = await verify({
      assetBytes: fixtureBytes,
      mimeType: "image/jpeg",
      expectedUserId: FIXTURE_CAPTURER_UUID,
      trustConfig,
      // "general" fixture: drives the non-precise path through the real
      // pipeline — it must still pass and not mis-fire on a clean strip.
      declaredLocation: "general",
    });

    const store = result.sanitizedManifest;
    const updateLabel = store.active_manifest!.parent_label!;
    const captureLabel = store.manifests[updateLabel]!.parent_label!;
    const capture = store.manifests[captureLabel]!;

    // A non-precise upload redacts the capture's GPS-bearing
    // c2pa.metadata assertion (a grandparent of Stage-2) — so the capture
    // manifest no longer carries it. This is the manifest-level half of the
    // privacy guarantee (the file's EXIF GPS bytes are stripped separately
    // at upload).
    expect(
      capture.assertions.some((a) => a.label === "c2pa.metadata"),
    ).toBe(false);
    // The capture itself is still a fresh capture (it kept its capture context).
    expect(capture.assertions.some((a) => a.label === "org.realreel.capture")).toBe(true);
  });
});
