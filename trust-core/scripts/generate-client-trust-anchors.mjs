// Regenerates src/trust-list/client-trust-anchors.generated.ts from the
// verifier's trust-sources.yaml + the PEM files it references.
//
//   npm run codegen:trust-anchors   (from trust-core/)
//
// The two bundles must byte-equal the ones the verifier's loader builds at
// boot: `sources:` roots for signers, `tsa_roots:` for timestamps, each PEM
// trimmed and joined with "\n". verifier/__tests__/
// client-trust-anchors-lockstep.test.ts asserts it, so a stale generated file
// fails CI rather than shipping a client pool that disagrees with the server's.
//
// Declared-but-missing PEMs are warned and skipped, mirroring the loader
// (which tolerates them at boot) — so "regenerate" always reproduces the
// pool the loader would actually build, including mid-onboarding or
// mid-removal states.
//
// The `yaml` import resolves through the npm-workspace hoist (it's a
// verifier dependency); this script only ever runs inside the monorepo,
// and the published trust-core package itself stays dependency-free.

import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

const HERE = dirname(fileURLToPath(import.meta.url));
const VERIFIER_DIR = resolve(HERE, "..", "..", "verifier");
const YAML_PATH = resolve(VERIFIER_DIR, "trust-sources.yaml");
const OUT_PATH = resolve(
  HERE,
  "..",
  "src",
  "trust-list",
  "client-trust-anchors.generated.ts",
);

const raw = parseYaml(readFileSync(YAML_PATH, "utf-8"));

function loadGroup(key) {
  const included = [];
  for (const entry of raw?.[key] ?? []) {
    const pemPath = resolve(VERIFIER_DIR, entry.root_cert);
    if (!existsSync(pemPath)) {
      console.warn(
        `warning: skipping '${entry.id}' — root_cert not found at ${pemPath} (the loader skips it too)`,
      );
      continue;
    }
    included.push({ ...entry, pem: readFileSync(pemPath, "utf-8").trim() });
  }
  if (included.length === 0) {
    throw new Error(`no ${key} roots found in ${YAML_PATH} — refusing to emit`);
  }
  // Sources may share a root file.
  const pem = [...new Set(included.map((e) => e.pem))].join("\n");
  // Each bundle is emitted as a template literal so the generated file
  // diffs line-by-line like the PEMs themselves.
  if (pem.includes("`") || pem.includes("${")) {
    throw new Error(
      "PEM bundle contains template-literal metacharacters — switch the emitter to JSON.stringify",
    );
  }
  const list = included.map((e) => `//   - verifier/${e.root_cert} (${e.id})`).join("\n");
  return { pem, list };
}

const signers = loadGroup("sources");
const tsas = loadGroup("tsa_roots");

writeFileSync(
  OUT_PATH,
  `// GENERATED FILE — DO NOT EDIT.
// Regenerate with \`npm run codegen:trust-anchors\` (in trust-core/) after any
// change to verifier/trust-sources.yaml or a PEM it references. Byte-lockstep
// with the verifier's boot-time trust pool is asserted by
// verifier/__tests__/client-trust-anchors-lockstep.test.ts.
//
// Signers (in order):
${signers.list}
// Timestamps (in order):
${tsas.list}

/**
 * The roots the Cloud Run verifier loads at boot, as two PEM bundles: those that
 * may vouch for a manifest's signer, and those that may vouch for a timestamp.
 * c2pa-rs checks each against its own kind alone.
 *
 * Pass as \`trustAnchors\` to \`@realreel/photo-attest\`'s Stage-2 and
 * Update-Manifest sign calls (that option's doc has the rationale), so sign-time
 * validation and the verifier trust the same roots.
 *
 * Dev builds sign under the throwaway \`realreel-ca-dev\` hierarchy, which is not
 * in this published bundle, so a dev RealReel parent records untrusted at
 * ingest. The dev verifier anchors that hierarchy, so its own validation clears
 * it.
 */
export const CLIENT_TRUST_ANCHORS: Readonly<{
  signerAnchorsPem: string;
  tsaAnchorsPem: string;
}> = {
  signerAnchorsPem: \`${signers.pem}\`,
  tsaAnchorsPem: \`${tsas.pem}\`,
};
`,
);
console.log(
  `wrote ${OUT_PATH} (signers: ${signers.pem.length} bytes, timestamps: ${tsas.pem.length} bytes)`,
);
