// org.realreel.web_upload: the web counterpart of the device attestation
// envelopes. Uploads made on the website are all signed with one server key, so
// this single-use challenge is what ties a file to the user posting it.

import { WEB_UPLOAD_LABEL } from "@realreel/c2pa-trust-core";
import type { ManifestShape } from "../c2pa-shape.js";
import { VerifyError, VerifyErrorCode } from "../errors.js";
import type { WebChallengeBurner } from "../ports.js";

/** Burns the manifest's challenge for `userId`. Throws ATTESTATION_REPLAY when
 * it was already used or was issued to another user. */
export async function consumeWebUploadChallenge(
  manifest: ManifestShape,
  userId: string,
  burner: WebChallengeBurner,
): Promise<void> {
  const data = manifest.assertions?.find((a) => a?.label === WEB_UPLOAD_LABEL)?.data;
  const challenge = (data as { challenge?: unknown } | null | undefined)?.challenge;
  if (typeof challenge !== "string" || challenge.length === 0) {
    throw new VerifyError(
      VerifyErrorCode.ATTESTATION_MISSING,
      `Stage 2 manifest carries no ${WEB_UPLOAD_LABEL} challenge`,
    );
  }
  try {
    await burner.burnWebUpload(challenge, userId);
  } catch (e) {
    const message = e instanceof Error ? e.message : String(e);
    if (!message.includes("attestation_challenge_unavailable")) throw e;
    throw new VerifyError(VerifyErrorCode.ATTESTATION_REPLAY, `Stage 2 ${message}`);
  }
}
