// The preflight gate: whether a capture may be uploaded, decided from its
// parsed manifest store. The app and web-signer share it so both give the same
// answer. It never checks certificate chains; the verifier does.

import { CAPTURE_ALLOWED_ACTIONS, extractCreatedDigitalSourceType, findDisallowedActions } from "../policies/actions.js";
import { findContentTamperCodes } from "../policies/binding.js";
import { findGenerativeAiSource } from "../policies/generative-ai.js";
import { isTimestampUpdateManifest, requireFreshCapture, resolveParentOfIngredient } from "../policies/structure.js";
import { getActiveManifest, type ManifestShape, type ManifestStoreShape } from "../shapes/index.js";
import { findTrustedIssuer, type TrustedIssuer } from "../trust-list/index.js";
import { extractAssertionCoordinates, parentAssertionsCarryGps, type GpsCoordinates } from "./gps.js";

/**
 * Why a file can't be uploaded, split by what the user can do about it.
 * `NO_C2PA_MANIFEST` comes from the caller's manifest read; the evaluator
 * starts from a parsed store and never returns it.
 */
export type CaptureGateReason =
  | "NO_C2PA_MANIFEST"
  | "ISSUER_NOT_TRUSTED"
  | "AI_GENERATED"
  | "EDITED"
  | "MANIFEST_MALFORMED";

export type CaptureGateResult =
  | {
      ok: true;
      issuer: TrustedIssuer;
      /** Label of the capture manifest, beneath any timestamp Update Manifest. */
      captureLabel: string;
      /** The capture's assertion labels as its URIs spell them (a repeat ends
       * `__1`): what a `c2pa.redacted` action can target. */
      assertionLabels: ReadonlySet<string>;
      /** Whether the capture's signed metadata carries GPS. */
      parentAssertionHasGps: boolean;
      /** The coordinates that metadata records, or null. */
      parentAssertionCoords: GpsCoordinates | null;
      /** The capture's `c2pa.created` digitalSourceType, or null. */
      parentDigitalSourceType: string | null;
    }
  | {
      ok: false;
      reason: CaptureGateReason;
      /** For logs, not for display. */
      detail: string;
    };

const UPDATE_MANIFEST_MAX_DEPTH = 4;
/** Past this the walk stops and the result stays ISSUER_NOT_TRUSTED. */
const TRUSTED_ANCESTOR_MAX_DEPTH = 8;

/**
 * A trusted capture above `from` in its `parentOf` chain. It separates "edited
 * photo from a trusted camera" from "unrecognized camera". `componentOf` is
 * not followed: a collage containing a trusted photo is not an edit of it.
 */
function findTrustedAncestor(
  store: ManifestStoreShape,
  from: ManifestShape,
): { issuer: TrustedIssuer; label: string } | null {
  const visited = new Set<string>();
  let frontier: ManifestShape[] = [from];
  for (let depth = 0; depth < TRUSTED_ANCESTOR_MAX_DEPTH && frontier.length > 0; depth++) {
    const next: ManifestShape[] = [];
    for (const manifest of frontier) {
      for (const ingredient of manifest.ingredients ?? []) {
        if (!ingredient || ingredient.relationship !== "parentOf") continue;
        const label = ingredient.active_manifest;
        if (!label || visited.has(label)) continue;
        visited.add(label);
        const parent = store.manifests?.[label];
        if (!parent) continue;
        const issuer = findTrustedIssuer(parent);
        if (issuer) return { issuer, label };
        next.push(parent);
      }
    }
    frontier = next;
  }
  return null;
}

/** Evaluate a parsed manifest store. Checks run in order; the first failure wins. */
export function evaluateCaptureForUpload(store: ManifestStoreShape): CaptureGateResult {
  const active = getActiveManifest(store);
  if (!active) {
    return {
      ok: false,
      reason: "MANIFEST_MALFORMED",
      detail: `manifest store has no resolvable active manifest (active_manifest='${store.active_manifest ?? "(missing)"}')`,
    };
  }

  // Ahead of trust: AI output is refused whoever signed it.
  const generative = findGenerativeAiSource(store);
  if (generative) {
    return {
      ok: false,
      reason: "AI_GENERATED",
      detail: `manifest '${generative.label}' declares ${generative.action} with digitalSourceType '${generative.digitalSourceType}'`,
    };
  }

  // A capture timestamped after the fact has an Update Manifest on top. The
  // checks below are about the capture beneath it.
  let capture = active;
  let captureLabel = store.active_manifest ?? "";
  let depth = 0;
  while (isTimestampUpdateManifest(capture)) {
    if (++depth > UPDATE_MANIFEST_MAX_DEPTH) {
      return {
        ok: false,
        reason: "MANIFEST_MALFORMED",
        detail: `interposed timestamp Update Manifest chain exceeds depth ${UPDATE_MANIFEST_MAX_DEPTH}`,
      };
    }
    const parent = resolveParentOfIngredient(store, capture);
    if (!parent.ok) {
      return {
        ok: false,
        reason: "MANIFEST_MALFORMED",
        detail: `timestamp Update Manifest parent unresolved: ${parent.detail}`,
      };
    }
    capture = parent.parent;
    captureLabel = parent.parentLabel;
  }

  const issuer = findTrustedIssuer(capture);
  if (!issuer) {
    const observedIssuer = capture.signature_info?.issuer ?? "(no signature_info)";
    const ancestor = findTrustedAncestor(store, capture);
    if (ancestor) {
      const observedCn = capture.signature_info?.common_name ?? "(no common_name)";
      return {
        ok: false,
        reason: "EDITED",
        detail: `untrusted manifest (issuer: '${observedIssuer}', common_name: '${observedCn}') derives from a trusted ${ancestor.issuer.id} capture (label: '${ancestor.label}') via its parentOf chain`,
      };
    }
    return {
      ok: false,
      reason: "ISSUER_NOT_TRUSTED",
      detail: `issuer not in trust list: '${observedIssuer}'`,
    };
  }

  const derived = requireFreshCapture(capture);
  if (derived) {
    return {
      ok: false,
      reason: "EDITED",
      detail: `active manifest has ${derived.ingredientCount} upstream ingredient(s); parent label(s): ${derived.parentLabels.join(", ")}`,
    };
  }

  const disallowed = findDisallowedActions(capture, CAPTURE_ALLOWED_ACTIONS);
  if (disallowed) {
    return {
      ok: false,
      reason: "EDITED",
      detail: `manifest declares disallowed actions: ${disallowed.disallowed.join(", ")}`,
    };
  }

  // Last, so a declared edit reports as one. This is the reader's verdict over
  // the actual bytes: changed without being re-signed.
  const tamperCodes = findContentTamperCodes(store.validation_status);
  if (tamperCodes.length > 0) {
    return {
      ok: false,
      reason: "EDITED",
      detail: `content tamper codes from local validation: ${tamperCodes.join(", ")}`,
    };
  }

  return {
    ok: true,
    issuer,
    captureLabel,
    assertionLabels: new Set(
      (capture.assertions ?? [])
        .map((a) => (a.label && a.instance ? `${a.label}__${a.instance}` : a.label))
        .filter((l): l is string => typeof l === "string" && l.length > 0),
    ),
    parentAssertionHasGps: parentAssertionsCarryGps(capture.assertions),
    parentAssertionCoords: extractAssertionCoordinates(capture.assertions),
    parentDigitalSourceType: extractCreatedDigitalSourceType(capture),
  };
}
