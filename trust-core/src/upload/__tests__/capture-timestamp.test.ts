import { describe, expect, it } from "vitest";

import type { ManifestStoreShape } from "../../shapes/index.js";
import { isParentUnstamped } from "../capture-timestamp.js";

const upload = (stamps: object | undefined, recorded: object = {}): ManifestStoreShape => ({
  active_manifest: "upload",
  manifests: {
    upload: {
      assertions: stamps ? [{ label: "c2pa.time-stamp", data: stamps }] : [],
      ingredients: [
        {
          active_manifest: "capture",
          relationship: "parentOf",
          validation_results: { activeManifest: recorded },
        },
      ],
    },
    capture: {},
  },
});
const code = (c: string) => [{ code: c }];

describe("isParentUnstamped", () => {
  it.each<[string, ManifestStoreShape]>([
    ["the upload stamps the capture", upload({ capture: "token" })],
    ["the capture's own timestamp is trusted", upload(undefined, { success: code("timeStamp.trusted") })],
    ["the capture has one that isn't", upload(undefined, { informational: code("timeStamp.untrusted") })],
  ])("is false when %s", (_, store) => {
    expect(isParentUnstamped(store)).toBe(false);
  });

  it.each<[string, ManifestStoreShape]>([
    ["there is no timestamp", upload(undefined, { success: code("signingCredential.trusted") })],
    ["the upload stamps only another manifest", upload({ other: "token" })],
    ["the upload has no parent", { active_manifest: "upload", manifests: { upload: {} } }],
  ])("is true when %s", (_, store) => {
    expect(isParentUnstamped(store)).toBe(true);
  });
});
