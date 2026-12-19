// Manifest structural rules. Pure functions — no I/O, no error class
// dependency. Both validators wrap a non-null violation in a domain-
// appropriate error (server: VerifyError; client: ClientGateResult), sharing
// the same structural logic so they can't disagree.

import type { ManifestShape, ManifestStoreShape } from "../shapes/manifest.js";
import { findTrustedIssuer } from "../trust-list/trusted-issuers.js";
import { findDisallowedActions } from "./actions.js";

/** Result of a successful parent-ingredient resolution. */
export interface ParentResolution {
  ok: true;
  /** The C2PA label string that pointed at the parent — same string the
   * active manifest's ingredient.active_manifest field carries. */
  parentLabel: string;
  /** The parent manifest object, ready for further validation. */
  parent: ManifestShape;
}

/** Discriminated failure cases for resolveParentOfIngredient.
 *
 * The `reason` is a stable enum string. Server callers map specific
 * reasons to VerifyErrorCode (`dangling_parent_ref` →
 * MANIFEST_MALFORMED; everything else → SIGNATURE_INVALID); client
 * callers map them to ClientGateReason. The `detail` string is
 * human-readable + safe to surface in server response bodies / Sentry
 * tags. */
export type ParentResolutionFailure =
  | {
      ok: false;
      /** Active manifest has more than one ingredient. */
      reason: "too_many_ingredients";
      detail: string;
      /** Observed ingredient count, for telemetry. */
      ingredientCount: number;
    }
  | {
      ok: false;
      /** Active manifest has zero ingredients — caller required one. */
      reason: "no_ingredients";
      detail: string;
    }
  | {
      ok: false;
      /** Single ingredient present but its relationship isn't parentOf. */
      reason: "wrong_relationship";
      detail: string;
      /** Observed relationship value (may be undefined → "(missing)"). */
      observed: string;
    }
  | {
      ok: false;
      /** Ingredient parent label is absent OR points at a label that
       * isn't in the manifest store. */
      reason: "dangling_parent_ref";
      detail: string;
    };

/**
 * Validate Stage-2-style ingredient structure: exactly one ingredient,
 * `parentOf` relationship, label resolves to a manifest in the store.
 *
 * Returns the resolved parent on success, a structured failure
 * otherwise. Server uses MANIFEST_MALFORMED for `dangling_parent_ref`
 * (the manifest tree is internally inconsistent — a build / emitter
 * bug, not a user mistake) and SIGNATURE_INVALID for the other cases
 * (the manifest is well-formed but declares an edit chain we don't
 * accept).
 */
export function resolveParentOfIngredient(
  store: ManifestStoreShape,
  active: ManifestShape,
): ParentResolution | ParentResolutionFailure {
  const ingredients = active.ingredients ?? [];
  if (ingredients.length === 0) {
    return {
      ok: false,
      reason: "no_ingredients",
      detail: "must have exactly one ingredient (got 0)",
    };
  }
  if (ingredients.length !== 1) {
    return {
      ok: false,
      reason: "too_many_ingredients",
      detail: `must have exactly one ingredient (got ${ingredients.length})`,
      ingredientCount: ingredients.length,
    };
  }
  const ingredient = ingredients[0]!;
  if (ingredient.relationship !== "parentOf") {
    const observed = ingredient.relationship ?? "(missing)";
    return {
      ok: false,
      reason: "wrong_relationship",
      detail: `ingredient relationship must be 'parentOf' (got '${observed}')`,
      observed,
    };
  }
  const parentLabel = ingredient.active_manifest;
  if (!parentLabel) {
    return {
      ok: false,
      reason: "dangling_parent_ref",
      detail: "parent ingredient is missing active_manifest label",
    };
  }
  const parent = store.manifests?.[parentLabel];
  if (!parent) {
    return {
      ok: false,
      reason: "dangling_parent_ref",
      detail: `parent ingredient references a missing manifest (label='${parentLabel}')`,
    };
  }
  return { ok: true, parentLabel, parent };
}

/** Result of a failed fresh-capture check. Carries the labels of every
 * upstream ingredient so triage + Sentry tags can identify what
 * derivation chain was being claimed. Deduplicated; unlabeled ingredients
 * surface as the literal string "(unlabeled)" so message formatters can
 * print them inline. */
export interface FreshCaptureViolation {
  parentLabels: string[];
  ingredientCount: number;
}

/**
 * Validate "fresh capture" structure: the manifest has zero upstream
 * ingredients (realreel Stage 1 rejects any ingredient chain on the parent).
 * Returns null when the manifest is a fresh capture; otherwise the violation
 * with the parent labels (for telemetry).
 */
export function requireFreshCapture(
  manifest: ManifestShape,
): FreshCaptureViolation | null {
  const ingredients = manifest.ingredients ?? [];
  if (ingredients.length === 0) return null;
  return {
    parentLabels: ingredients.map((i) => i.active_manifest ?? "(unlabeled)"),
    ingredientCount: ingredients.length,
  };
}

/** Stage-2 upload-time attestation envelope labels. A correctly built client
 * emits exactly one platform's envelope on the Stage-2 (upload) manifest:
 * iOS → APP_ATTEST_LABEL, Android → PLAY_INTEGRITY_LABEL. The verifier's
 * realreel profile rejects a stage carrying both (manifest stuffing / build
 * bug) before any nonce burn. */
export const APP_ATTEST_LABEL = "org.realreel.app_attest";
export const PLAY_INTEGRITY_LABEL = "org.realreel.play_integrity";

/** The web-signer's counterpart: `{ challenge }`, the single-use challenge the
 * verifier burns when an upload made on the website is posted. */
export const WEB_UPLOAD_LABEL = "org.realreel.web_upload";

/** Assertion label for an RFC 3161 timestamp of another manifest's signature
 * (C2PA 2.5 §16.7.2): a map of manifest label to token. Two manifests carry
 * one: the Update Manifest the app adds to an offline capture once it is back
 * online, and an upload whose capture had no timestamp. The `sigTst2` a capture
 * fetches while signing is in its COSE header instead. */
export const TIMESTAMP_ASSERTION_LABEL = "c2pa.time-stamp";

/** Assertion label for capture/upload metadata (EXIF, QuickTime) serialized as
 * JSON-LD per C2PA 2.x §18.16 — RealReel signers emit this on both stages.
 * The 1.x labels below survive only on third-party parents (wrap mode: a
 * Pixel's own manifest is outside our control) and on media verified before
 * the cutover; readers check METADATA_ASSERTION_LABEL first, then fall back. */
export const METADATA_ASSERTION_LABEL = "c2pa.metadata";
export const LEGACY_EXIF_ASSERTION_LABEL = "stds.exif";
export const LEGACY_IPTC_ASSERTION_LABEL = "stds.iptc";

/** c2pa-rs adds `c2pa.opened` for the parent. */
const UPDATE_MANIFEST_ALLOWED_ACTIONS: ReadonlySet<string> = new Set(["c2pa.opened"]);

/**
 * Whether `manifest` only timestamps the capture beneath it, as the Update
 * Manifest the app adds to an offline capture does. Callers step past one to
 * the capture; anything else is judged as the capture itself, and refused as an
 * edit because it has an ingredient.
 *
 * An upload can carry a timestamp of its capture too, and c2pa-rs's JSON leaves
 * out the hash assertions that would tell the two apart. So this asks for all an
 * Update Manifest is: no action but `c2pa.opened`, one `parentOf` ingredient, a
 * phone's RealReel certificate, and no RealReel assertion.
 */
export function isTimestampUpdateManifest(manifest: ManifestShape): boolean {
  // The gate must not throw on a malformed entry.
  const labels = (manifest.assertions ?? []).map((a) => a?.label);
  const ingredients = manifest.ingredients ?? [];
  return (
    labels.includes(TIMESTAMP_ASSERTION_LABEL) &&
    !labels.some((label) => typeof label === "string" && label.startsWith("org.realreel.")) &&
    ingredients.length === 1 &&
    ingredients[0]?.relationship === "parentOf" &&
    findDisallowedActions(manifest, UPDATE_MANIFEST_ALLOWED_ACTIONS) === null &&
    findTrustedIssuer(manifest)?.id === "realreel"
  );
}
