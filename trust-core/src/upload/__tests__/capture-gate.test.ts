import { describe, expect, it } from "vitest";

import type { IngredientShape, ManifestShape, ManifestStoreShape } from "../../shapes/index.js";
import { evaluateCaptureForUpload } from "../capture-gate.js";

const IPTC = "http://cv.iptc.org/newscodes/digitalsourcetype/";

function manifest(
  signer: { issuer?: string; common_name?: string } | null,
  actions: Record<string, unknown>[],
  ingredients: IngredientShape[] = [],
): ManifestShape {
  return {
    ...(signer ? { signature_info: signer } : {}),
    assertions: [{ label: "c2pa.actions.v2", data: { actions } }],
    ingredients,
  };
}

const REALREEL = { issuer: "Whole Earth Labs LLC", common_name: "RealReel iOS" };
const REALREEL_WEB = { issuer: "Whole Earth Labs LLC", common_name: "RealReel Web" };
const PIXEL = { issuer: "Google LLC", common_name: "Pixel Camera" };
const GOOGLE_PHOTOS = { issuer: "Google LLC", common_name: "Google Photos" };
const ACME = { issuer: "Acme Cameras" };
const CREATED = [{ action: "c2pa.created" }];
const OPENED = [{ action: "c2pa.opened" }];
const parentOf = (label: string): IngredientShape => ({ active_manifest: label, relationship: "parentOf" });

/** A store whose first manifest is the active one. */
function store(manifests: Record<string, ManifestShape>, codes: string[] = []): ManifestStoreShape {
  return {
    active_manifest: Object.keys(manifests)[0]!,
    manifests,
    validation_status: codes.map((code) => ({ code })),
  };
}

const rejection = (s: ManifestStoreShape) => {
  const result = evaluateCaptureForUpload(s);
  return result.ok ? null : result.reason;
};

describe("evaluateCaptureForUpload: accepted", () => {
  it("returns what the upload needs from the capture", () => {
    const capture = manifest(PIXEL, [
      { action: "c2pa.created", digitalSourceType: `${IPTC}computationalCapture` },
    ]);
    capture.assertions!.push({
      label: "c2pa.metadata",
      data: { "exif:GPSLatitude": "40.6892", "exif:GPSLongitude": "-74.0445" },
    });
    const result = evaluateCaptureForUpload(store({ capture }));
    expect(result).toMatchObject({
      ok: true,
      issuer: { id: "pixel" },
      captureLabel: "capture",
      parentAssertionHasGps: true,
      parentAssertionCoords: { latitude: 40.6892, longitude: -74.0445 },
      parentDigitalSourceType: `${IPTC}computationalCapture`,
    });
  });

  it("judges the capture beneath a timestamp Update Manifest", () => {
    const update = manifest(REALREEL, OPENED, [parentOf("capture")]);
    update.assertions!.push({ label: "c2pa.time-stamp", data: { capture: "dG9rZW4=" } });
    const capture = manifest(REALREEL, CREATED);
    capture.assertions!.push({ label: "stds.exif", data: { "exif:GPSLatitude": "40.7" } });

    const result = evaluateCaptureForUpload(store({ update, capture }));
    expect(result).toMatchObject({
      ok: true,
      captureLabel: "capture",
      // Half a coordinate pair: enough to redact, not a place to sign.
      parentAssertionHasGps: true,
      parentAssertionCoords: null,
    });
    if (!result.ok) return;
    expect([...result.assertionLabels]).toEqual(["c2pa.actions.v2", "stds.exif"]);
  });

  it("names a repeated assertion the way its URI does", () => {
    const capture = manifest(REALREEL, CREATED);
    capture.assertions!.push({ label: "c2pa.metadata" }, { label: "c2pa.metadata", instance: 1 });
    const result = evaluateCaptureForUpload(store({ capture }));
    expect(result.ok && [...result.assertionLabels].slice(1)).toEqual([
      "c2pa.metadata",
      "c2pa.metadata__1",
    ]);
  });

  it("ignores codes that only say the reader has no trust anchors", () => {
    expect(
      rejection(
        store({ capture: manifest(PIXEL, CREATED) }, [
          "signingCredential.untrusted",
          "signingCredential.expired",
          "timeStamp.untrusted",
        ]),
      ),
    ).toBeNull();
  });
});

describe("evaluateCaptureForUpload: rejected", () => {
  it.each<[string, ManifestStoreShape]>([
    ["an unknown camera", store({ capture: manifest(ACME, CREATED) })],
    ["no signer", store({ capture: manifest(null, CREATED) })],
    [
      "an edit of an unknown camera's photo",
      store({ edit: manifest(ACME, OPENED, [parentOf("capture")]), capture: manifest(ACME, CREATED) }),
    ],
    [
      "a composite that only includes a trusted photo",
      store({
        collage: manifest(ACME, [{ action: "c2pa.placed" }], [
          { active_manifest: "capture", relationship: "componentOf" },
        ]),
        capture: manifest(PIXEL, CREATED),
      }),
    ],
    [
      "a parentOf cycle",
      store({ a: manifest(ACME, OPENED, [parentOf("b")]), b: manifest(ACME, OPENED, [parentOf("a")]) }),
    ],
  ])("ISSUER_NOT_TRUSTED: %s", (_, s) => {
    expect(rejection(s)).toBe("ISSUER_NOT_TRUSTED");
  });

  it.each<[string, ManifestStoreShape]>([
    [
      "an untrusted editor over a trusted capture",
      store({
        edit: manifest(GOOGLE_PHOTOS, OPENED, [parentOf("capture")]),
        capture: manifest(PIXEL, CREATED),
      }),
    ],
    [
      "two untrusted edits over a trusted capture",
      store({
        second: manifest(ACME, OPENED, [parentOf("first")]),
        first: manifest(GOOGLE_PHOTOS, OPENED, [parentOf("capture")]),
        capture: manifest(PIXEL, CREATED),
      }),
    ],
    [
      "an already uploaded photo",
      store({
        upload: manifest(REALREEL, OPENED, [parentOf("capture")]),
        capture: manifest(REALREEL, CREATED),
      }),
    ],
    [
      "a photo already uploaded from the website",
      store({
        upload: manifest(REALREEL_WEB, OPENED, [parentOf("capture")]),
        capture: manifest(REALREEL, CREATED),
      }),
    ],
    ...[REALREEL, REALREEL_WEB].map((signer): [string, ManifestStoreShape] => [
      `a photo already uploaded with its capture timestamped, signed as ${signer.common_name}`,
      store({
        upload: {
          ...manifest(signer, OPENED, [parentOf("capture")]),
          assertions: [
            { label: "c2pa.actions.v2", data: { actions: [...OPENED, { action: "c2pa.transcoded" }] } },
            { label: "c2pa.time-stamp", data: { capture: "dG9rZW4=" } },
          ],
        },
        capture: manifest(REALREEL, CREATED),
      }),
    ]),
    [
      "a trusted capture declaring an edit",
      store({ capture: manifest(PIXEL, [...CREATED, { action: "c2pa.cropped" }]) }),
    ],
    ["changed pixels", store({ capture: manifest(PIXEL, CREATED) }, ["assertion.dataHash.mismatch"])],
    ["changed video", store({ capture: manifest(PIXEL, CREATED) }, ["assertion.bmffHash.mismatch"])],
    ["a broken signature", store({ capture: manifest(REALREEL, CREATED) }, ["claimSignature.mismatch"])],
  ])("EDITED: %s", (_, s) => {
    expect(rejection(s)).toBe("EDITED");
  });

  it.each<[string, ManifestStoreShape]>([
    [
      "an unknown signer",
      store({
        image: manifest(ACME, [{ action: "c2pa.created", digitalSourceType: `${IPTC}trainedAlgorithmicMedia` }]),
      }),
    ],
    [
      "an AI edit of a trusted capture",
      store({
        edit: manifest(
          GOOGLE_PHOTOS,
          [{ action: "c2pa.edited", digitalSourceType: `${IPTC}compositeWithTrainedAlgorithmicMedia` }],
          [parentOf("capture")],
        ),
        capture: manifest(PIXEL, CREATED),
      }),
    ],
  ])("AI_GENERATED, ahead of trust: %s", (_, s) => {
    expect(rejection(s)).toBe("AI_GENERATED");
  });

  it("ISSUER_NOT_TRUSTED: a capture signed as RealReel Web, which only signs uploads", () => {
    expect(rejection(store({ capture: manifest(REALREEL_WEB, CREATED) }))).toBe("ISSUER_NOT_TRUSTED");
  });

  it("MANIFEST_MALFORMED: no resolvable active manifest, or an Update Manifest with no capture", () => {
    expect(rejection({ active_manifest: "missing", manifests: {} })).toBe("MANIFEST_MALFORMED");
    const update = manifest(REALREEL, OPENED, [parentOf("missing")]);
    update.assertions!.push({ label: "c2pa.time-stamp", data: {} });
    expect(rejection(store({ update }))).toBe("MANIFEST_MALFORMED");
  });
});
