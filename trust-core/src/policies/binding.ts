// Hard-binding policy — "were the capture's BYTES actually verified against
// its signed hash." Pure functions shared by the client preflight gate and
// the server verifier so they can't disagree.
//
// Editing an asset's bytes breaks its hard binding (`c2pa.hash.data` /
// `c2pa.hash.bmff.*`) while leaving the claim SIGNATURE valid — the
// signature covers the claim, not the pixels. The binding can only be
// checked by whoever holds the ORIGINAL bytes:
//
//   * The CLIENT gate holds them (the just-picked file): its anchorless
//     reader reports binding failures in store-level validation_status;
//     findContentTamperCodes filters out the trust-config noise.
//   * The SERVER never holds them — upload transforms replace the parent's
//     bytes. The sole surviving carrier of the verdict is the sign-time
//     report photo-attest records into the Stage-2 `c2pa.ingredient.v3`
//     assertion; findRecordedBindingViolation judges it and the verifier
//     rejects violations (PARENT_BINDING_FAILED). Trust footing: same as
//     the declared action list — honest in a genuine build, underwritten by
//     the per-upload platform attestation.

import type {
  IngredientShape,
  ManifestStoreShape,
  ValidationStatusEntryShape,
} from "../shapes/manifest.js";

// Google Pixel videos' `c2pa.hash.bmff.v3` exclusions use indexed xpaths
// (`/moov[1]/trak[3]`). A signer whose c2pa-rs can't resolve those (below 0.91,
// photo-attest below 0.8.0) records a false `assertion.bmffHash.mismatch`, and
// this policy rejects it like any other.

/** validation-code prefixes that speak to a hard binding (any family we
 * could ever meet; boxes/collection included defensively). */
const BINDING_CODE_PREFIXES = [
  "assertion.dataHash.",
  "assertion.bmffHash.",
  "assertion.boxesHash.",
  "assertion.collectionHash.",
] as const;

/** Explicit binding FAILURE suffixes. Suffix-matched (not "anything that
 * isn't `.match`") because c2pa-rs also emits ADVISORY binding codes —
 * `assertion.dataHash.additionalExclusionsPresent` rides in every Pixel
 * photo's recorded report — and sweeping those in would hard-reject genuine
 * media if a future SDK ever re-buckets them. Unknown failure spellings are
 * still caught by the positive-proof requirement in
 * findRecordedBindingViolation. */
const BINDING_FAILURE_SUFFIXES = [
  ".mismatch",
  ".missing",
  ".malformed",
  ".invalid",
] as const;

/** True iff `code` is a hard-binding validation code (either polarity). */
export function isBindingCode(code: string): boolean {
  return BINDING_CODE_PREFIXES.some((p) => code.startsWith(p));
}

/** Entries → code strings, dropping malformed entries (native JSON is an
 * unchecked cast; a null entry or non-string code must not throw out of the
 * gate). */
function validCodes(
  entries: ValidationStatusEntryShape[] | undefined,
): string[] {
  return (entries ?? [])
    .map((e) => e?.code)
    .filter((code): code is string => typeof code === "string");
}

/** Filter a validation entry list down to hard-binding FAILURE codes. */
export function findBindingFailureCodes(
  entries: ValidationStatusEntryShape[] | undefined,
): string[] {
  return validCodes(entries).filter(
    (code) =>
      isBindingCode(code) &&
      BINDING_FAILURE_SUFFIXES.some((s) => code.endsWith(s)),
  );
}

/**
 * CLIENT-side tamper filter for a freshly-read file's store-level
 * validation_status. DENYLIST shape so unknown codes fail CLOSED: the array
 * only ever carries failure-bucket codes, and the anchorless client reader's
 * benign set is small and closed — `signingCredential.*` /
 * `timeStamp.untrusted` (no trust anchors configured) plus advisory
 * binding notes and positive proofs, should they ever leak in. Everything
 * else is treated as tamper.
 */
export function findContentTamperCodes(
  entries: ValidationStatusEntryShape[] | undefined,
): string[] {
  return validCodes(entries).filter(
    (code) =>
      !code.startsWith("signingCredential.") &&
      code !== "timeStamp.untrusted" &&
      !code.endsWith(".additionalExclusionsPresent") &&
      !code.endsWith(".match"),
  );
}

/** Discriminated failure cases for findRecordedBindingViolation. Stable
 * `reason` strings; `detail` is human-readable and safe for server response
 * bodies / Sentry tags. */
export type RecordedBindingViolation =
  | {
      /** No ingredient entry referencing the capture carries a sign-time
       * validation report. Every genuine RealReel Stage 2 records one
       * (photo-attest addIngredient), so absence means an old/foreign
       * builder — fail closed. */
      reason: "no_recorded_results";
      detail: string;
    }
  | {
      /** A report exists but its success bucket lacks a positive binding
       * proof. */
      reason: "match_missing";
      detail: string;
    }
  | {
      /** The report carries recorded hard-binding failures — the parent's
       * bytes did not match its signed hash at Stage-2 sign time. */
      reason: "binding_failure";
      detail: string;
      failureCodes: string[];
    };

/**
 * Judge the SIGN-TIME binding verdict recorded for the capture manifest.
 *
 * The capture is checked against its bytes each time a manifest is signed over
 * it: by the upload in the common shape, by the Update Manifest and then the
 * upload for a capture timestamped later. The upload's check is then recorded
 * on its entry for the Update Manifest. So no entry for the capture, or for a
 * manifest made from it, may record a binding failure.
 *
 * Every entry for the capture itself must also carry at least one positive
 * binding proof (`assertion.*Hash.match`, any family — the genuine SDK picks
 * the family; requiring a specific one buys nothing against a hostile build and
 * would hard-reject e.g. BMFF stills). First violation wins.
 *
 * Pure judgment — callers map violations onto their error domain (server:
 * PARENT_BINDING_FAILED). See the known-limitation note above.
 */
export function findRecordedBindingViolation(
  store: ManifestStoreShape,
  captureLabel: string,
): RecordedBindingViolation | null {
  const captureEntries: IngredientShape[] = [];
  const checkedLabels = new Set([captureLabel]);
  for (const [label, manifest] of Object.entries(store.manifests ?? {})) {
    for (const ingredient of manifest.ingredients ?? []) {
      if (ingredient.active_manifest === captureLabel) {
        captureEntries.push(ingredient);
        checkedLabels.add(label);
      }
    }
  }

  if (captureEntries.length === 0) {
    return {
      reason: "no_recorded_results",
      detail: `no ingredient entry references capture '${captureLabel}'`,
    };
  }

  for (const manifest of Object.values(store.manifests ?? {})) {
    for (const ingredient of manifest.ingredients ?? []) {
      if (!checkedLabels.has(ingredient.active_manifest ?? "")) continue;
      const failureCodes = findBindingFailureCodes(
        ingredient.validation_results?.activeManifest?.failure,
      );
      if (failureCodes.length > 0) {
        return {
          reason: "binding_failure",
          detail: `recorded hard-binding failure(s): ${failureCodes.join(", ")}`,
          failureCodes,
        };
      }
    }
  }

  for (const entry of captureEntries) {
    const recorded = entry.validation_results?.activeManifest;
    if (!recorded) {
      return {
        reason: "no_recorded_results",
        detail:
          "capture ingredient carries no sign-time validation report " +
          "(validation_results absent)",
      };
    }

    const hasMatch = validCodes(recorded.success).some(
      (code) => isBindingCode(code) && code.endsWith(".match"),
    );
    if (!hasMatch) {
      return {
        reason: "match_missing",
        detail:
          "recorded results lack a positive binding proof (assertion.*Hash.match)",
      };
    }
  }

  return null;
}
