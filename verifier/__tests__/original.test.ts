import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, it } from "vitest";
import { enforceOriginal, loadTrustConfig, readOriginalStore } from "../src/original.js";

const path = (name: string) => resolve(import.meta.dirname, name);

it("reports an expired certificate as the capture's", async () => {
  // Untimestamped, and its leaf expired 2026-10-25.
  const asset = { path: path("fixtures/v2-hierarchy-signed.jpg"), mimeType: "image/jpeg" };
  const loaded = await loadTrustConfig(path("../trust-sources.yaml"));
  const root = await readFile(path("fixtures/v2-hierarchy-test-root.pem"), "utf8");
  const trustConfig = { ...loaded, signerAnchorsPem: `${loaded.signerAnchorsPem}\n${root}` };
  const store = (await readOriginalStore(asset, trustConfig))!;
  await expect(
    enforceOriginal({ store, asset, trustConfig, networkRevocation: false }),
  ).rejects.toMatchObject({ code: "CERT_EXPIRED", detail: "capture: certificate expired" });
});

it("requires version 2 claims", async () => {
  const asset = { path: path("fixtures/pixel-og.jpg"), mimeType: "image/jpeg" };
  const trustConfig = await loadTrustConfig(path("../trust-sources.yaml"));
  const store = (await readOriginalStore(asset, trustConfig))!;
  const check = () => enforceOriginal({ store, asset, trustConfig, networkRevocation: false });
  await check();
  store.manifests![store.active_manifest!]!.claim_version = 1;
  await expect(check()).rejects.toMatchObject({ detail: "claim version 1 is not supported" });
});
