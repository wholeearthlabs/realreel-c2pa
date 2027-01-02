// Unit tests for the location-privacy gate — pure over (DerivedMetadata,
// declared level). Two layers compose (see location-privacy.ts):
//   - the declared-level check (a non-precise level forbids GPS in either
//     artifact), and
//   - the bytes-vs-assertion spine (arg-independent: bytes carrying GPS the
//     assertion lacks is a reject; the reverse passes).
// The byte-probe that produces bytesHadGps is pinned against real fixtures in
// derive-metadata.test.ts.

import { describe, it, expect } from "vitest";
import { enforceLocationPrivacy } from "../src/location-privacy.js";
// LocationLevel is trust-core's, not the gate's — location-privacy.ts imports
// it from there too, so take it from the same place rather than re-exporting.
import type { LocationLevel } from "@realreel/c2pa-trust-core";
import { VerifyError, VerifyErrorCode } from "../src/errors.js";
import type { DerivedMetadata } from "../src/derive-metadata.js";

const base: DerivedMetadata = {
  entries: [],
  latitude: null,
  longitude: null,
  location: null,
  metadataType: "exif",
  bytesHadGps: false,
};
const make = (o: Partial<DerivedMetadata>): DerivedMetadata => ({ ...base, ...o });

// The four GPS-presence states the gate distinguishes.
const NEITHER = {};
const BYTES_ONLY = { bytesHadGps: true };
const ASSERTION_ONLY = { latitude: 34.28, longitude: -119.28 };
const BOTH = { bytesHadGps: true, latitude: 34.28, longitude: -119.28 };

function expectViolation(derived: DerivedMetadata, declared: LocationLevel) {
  let thrown: unknown;
  try {
    enforceLocationPrivacy(derived, declared);
  } catch (e) {
    thrown = e;
  }
  expect(thrown).toBeInstanceOf(VerifyError);
  expect((thrown as VerifyError).code).toBe(
    VerifyErrorCode.LOCATION_PRIVACY_VIOLATION,
  );
}

describe("enforceLocationPrivacy — precise: bytes-vs-assertion spine (arg-independent)", () => {
  it("passes when neither side carries GPS", () => {
    expect(() => enforceLocationPrivacy(make(NEITHER), "precise")).not.toThrow();
  });

  it("passes when both sides carry GPS (precise, working)", () => {
    expect(() => enforceLocationPrivacy(make(BOTH), "precise")).not.toThrow();
  });

  it("REJECTS when bytes carry GPS the assertion lacks — the durable file leak", () => {
    expectViolation(make(BYTES_ONLY), "precise");
  });

  it("passes when the assertion carries GPS the bytes lack", () => {
    // Coordinates from the capture's signed metadata rather than its bytes, or
    // an EXIF round-trip that dropped: only what the user chose is published.
    expect(() => enforceLocationPrivacy(make(ASSERTION_ONLY), "precise")).not.toThrow();
  });
});

describe("enforceLocationPrivacy — bytes that couldn't be checked", () => {
  for (const declared of ["none", "general", "precise"] as const) {
    it(`asks for a retry on '${declared}' when no coordinates are signed`, () => {
      expect(() => enforceLocationPrivacy(make({ bytesHadGps: null }), declared)).toThrow(
        expect.objectContaining({ code: VerifyErrorCode.VERIFIER_UNAVAILABLE }),
      );
    });
  }

  it("passes when the person shared the coordinates", () => {
    expect(() =>
      enforceLocationPrivacy(make({ ...ASSERTION_ONLY, bytesHadGps: null }), "precise"),
    ).not.toThrow();
  });
});

describe("enforceLocationPrivacy — non-precise declared level forbids GPS in either artifact", () => {
  // "none" and "general" both mean "publish no coordinates" — general shares
  // only a coarse label, signed separately, never lat/lon. Identical here.
  for (const declared of ["none", "general"] as const) {
    describe(`declared = ${declared}`, () => {
      it("passes when neither side carries GPS (working strip)", () => {
        expect(() => enforceLocationPrivacy(make(NEITHER), declared)).not.toThrow();
      });

      it("REJECTS when bytes carry GPS (strip failed — durable file leak)", () => {
        expectViolation(make(BYTES_ONLY), declared);
      });

      it("REJECTS when the assertion carries GPS — the manifest leak the spine passes", () => {
        // The spine passes this (on a precise upload it is legitimate). A
        // non-precise declared level makes it an unambiguous leak, so reject.
        expectViolation(make(ASSERTION_ONLY), declared);
      });

      it("REJECTS when both sides carry GPS — closes the correlated double-regression blind spot", () => {
        // Both paths leaking in lockstep reads as a consistent "precise" to the
        // spine and would pass; the declared level catches it.
        expectViolation(make(BOTH), declared);
      });
    });
  }
});
