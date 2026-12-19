// c2pa-eku-capture.jpg: a capture whose leaf carries only the C2PA
// claim-signing and document-signing EKUs, under a throwaway root on a plain
// gradient base. Read through the real engine with the verifier's settings.

import { describe, it, expect } from "vitest";
import { readFile, mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Context, Reader } from "@contentauth/c2pa-node";

import { buildVerifierSettings } from "../src/verify.js";
import { loadTrustConfig } from "../src/trust/loader.js";
import { fixturePresent } from "./harness/_support.js";

const fixturesDir = resolve(import.meta.dirname, "fixtures");
const capture = resolve(fixturesDir, "c2pa-eku-capture.jpg");

// LFS-pulled fixtures may be pointer stubs (no `git lfs pull`) — skip then.
const fixtureExists = await fixturePresent("c2pa-eku-capture.jpg");

describe("signing-cert EKUs", () => {
  it.skipIf(!fixtureExists)("trusts a leaf whose only EKUs are C2PA claim signing / document signing", async () => {
    const tmp = await mkdtemp(join(tmpdir(), "signing-ekus-"));
    try {
      const yamlPath = join(tmp, "trust-sources.yaml");
      await writeFile(
        yamlPath,
        [
          "sources:",
          "  - id: realreel",
          "    name: capture root (test)",
          `    root_cert: ${resolve(fixturesDir, "parent-gate-capture-root.pem")}`,
          "    verification_profile: realreel",
          "",
        ].join("\n"),
      );
      const settings = buildVerifierSettings(await loadTrustConfig(yamlPath));
      const reader = await Reader.fromAsset(
        { buffer: await readFile(capture), mimeType: "image/jpeg" },
        new Context(settings),
      );
      const store = reader!.json() as unknown as {
        validation_status?: { code: string }[];
        validation_results?: { activeManifest?: { success?: { code: string }[] } };
      };
      expect(store.validation_status ?? []).toEqual([]);
      expect(store.validation_results?.activeManifest?.success?.map((e) => e.code)).toContain(
        "signingCredential.trusted",
      );
    } finally {
      await rm(tmp, { recursive: true, force: true });
    }
  });
});
