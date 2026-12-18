import { resolveParentOfIngredient, TIMESTAMP_ASSERTION_LABEL } from "../policies/structure.js";
import { getActiveManifest, type ManifestStoreShape } from "../shapes/index.js";

/**
 * Whether a signed upload leaves its parent with no timestamp, neither the
 * parent's own nor one in the upload's `c2pa.time-stamp` assertion. The capture
 * then stops being trusted when the camera's certificate expires, and c2pa-rs
 * reports nothing, so a signer checks this before it hands an upload over.
 *
 * Any `timeStamp.*` code the signer recorded for the parent means it has its
 * own: c2pa-rs's `skip_existing` looks for one without judging it. A parent
 * that is an Update Manifest is taken to have stamped the capture beneath it.
 */
export function isParentUnstamped(upload: ManifestStoreShape): boolean {
  const active = getActiveManifest(upload);
  const parent = active && resolveParentOfIngredient(upload, active);
  if (!parent?.ok) return true;
  const { success = [], informational = [], failure = [] } =
    active!.ingredients![0]!.validation_results?.activeManifest ?? {};
  const own = [...success, ...informational, ...failure].some(({ code }) => code.startsWith("timeStamp."));
  if (own) return false;
  const stamps = active!.assertions?.find((a) => a.label === TIMESTAMP_ASSERTION_LABEL)?.data;
  return !Object.hasOwn(Object(stamps), parent.parentLabel);
}
