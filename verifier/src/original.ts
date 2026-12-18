// The checks /verify makes on a Stage 2's capture, made on the capture file
// itself before a Stage 2 exists. The Stage 1 revocation denylist is left to
// /verify, because it needs the database.

import { Context, Reader } from "@contentauth/c2pa-node";
import { isBindingCode } from "@realreel/c2pa-trust-core";
import { getActiveManifest, type ManifestStoreShape } from "./c2pa-shape.js";
import { VerifyError, VerifyErrorCode } from "./errors.js";
import { enforceNoGenerativeAi } from "./generative-ai.js";
import {
  CAPTURE_ALLOWED_ACTIONS,
  classifyStrictValidationStatus,
  enforceActionsAllowlist,
  enforceFreshCaptureStage1,
  enforceOriginalRevocationStatus,
  enforceParentBinding,
  enforceParentRevocationStatus,
  enforceParentTrustSource,
  enforceRecordedIngredientResults,
  resolveCaptureThroughUpdateManifests,
} from "./profiles/_shared.js";
import { makeTrustSourceResolver } from "./trust/dispatcher.js";
import type { TrustConfig } from "./trust/types.js";
import { buildVerifierSettings, fetchesOcsp, readStoreWithOcsp, type MediaAsset } from "./verify.js";

export { VerifyError, VerifyErrorCode };
export { sniffContainer } from "./container-sniff.js";
export { C2PA_SIGNING_EKU_CONFIG, trustSettings, type EngineSettings, type MediaAsset } from "./verify.js";
export { loadTrustConfig, pemBundle } from "./trust/loader.js";
// For the web-signer's check of a post it signs a copy of.
export { readSignatureTime } from "./cert-validity.js";
export { identifyTrustSource } from "./trust/dispatcher.js";
export type { TrustConfig } from "./trust/types.js";

/** The original's manifest store, read offline. Null when the file carries no
 * manifest; throws on one that can't be parsed. `outline`: a video sent without
 * its media data, whose hard binding can't match, so that verdict is left out. */
export async function readOriginalStore(
  asset: MediaAsset,
  trustConfig: TrustConfig,
  outline = false,
): Promise<ManifestStoreShape | null> {
  const reader = await Reader.fromAsset(asset, new Context(buildVerifierSettings(trustConfig)));
  if (!reader) return null;
  const store = reader.json() as unknown as ManifestStoreShape;
  if (!outline) return store;
  const ofBytes = ({ code }: { code: string }) => isBindingCode(code) && code.endsWith(".mismatch");
  return { ...store, validation_status: store.validation_status?.filter((s) => !ofBytes(s)) };
}

/** Any expired certificate here is the capture's: no manifest is an upload's. */
function classifyCaptureStatus(store: ManifestStoreShape): void {
  classifyStrictValidationStatus(store.validation_status ?? [], "");
}

/**
 * Throws VerifyError unless the file could be the parent of an accepted Stage 2,
 * its revocation denylist aside. `store` is readOriginalStore's result for the
 * same file. Same checks and order as verifyRealReel, except that the capture's
 * hard binding is judged live, since these are still the bytes it covers. An
 * `outline` passes without that, so the whole file must be checked before signing.
 */
export async function enforceOriginal(args: {
  store: ManifestStoreShape;
  asset: MediaAsset;
  trustConfig: TrustConfig;
  networkRevocation: boolean;
  outline?: boolean;
}): Promise<void> {
  const { store, asset, trustConfig, networkRevocation, outline = false } = args;
  enforceNoGenerativeAi(store);
  classifyCaptureStatus(store);

  const active = getActiveManifest(store);
  if (!active) {
    throw new VerifyError(VerifyErrorCode.MANIFEST_MALFORMED, "no active manifest");
  }
  const resolveSource = makeTrustSourceResolver(trustConfig);
  const capture = resolveCaptureThroughUpdateManifests(store, active, resolveSource);
  enforceFreshCaptureStage1(capture);
  enforceActionsAllowlist(capture, CAPTURE_ALLOWED_ACTIONS, "Stage 1");
  const source = enforceParentTrustSource(capture, resolveSource);

  // A mismatch is already a validation_status reject; this requires the match.
  // c2pa-rs files it under the active manifest even when that is a timestamp
  // Update Manifest, which has no binding of its own.
  const matched = (store.validation_results?.activeManifest?.success ?? []).some(
    (e) => isBindingCode(e.code) && e.code.endsWith(".match"),
  );
  if (!matched && !outline) {
    throw new VerifyError(
      VerifyErrorCode.PARENT_BINDING_FAILED,
      "the capture's hard binding was not verified against the file's bytes",
    );
  }
  // An Update Manifest records its own verdict, which /verify will judge.
  if (capture !== active) enforceParentBinding(store, capture);
  enforceRecordedIngredientResults(store);

  if (source.revocation && fetchesOcsp(trustConfig, networkRevocation)) {
    const online = await readStoreWithOcsp(asset, trustConfig, source.revocation.ocsp_hosts);
    classifyCaptureStatus(online);
    if (capture === active) enforceOriginalRevocationStatus(store, online, source);
    else enforceParentRevocationStatus(store, online, capture, source);
  }
}
