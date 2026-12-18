import type { CaptureGateReason } from "@realreel/c2pa-trust-core/upload";

/** Codes this service answers with. `sign` also passes through the verifier's
 * VerifyErrorCode when a parent check fails. */
export type SignerErrorCode =
  | CaptureGateReason
  | "BAD_REQUEST"
  | "UNAUTHORIZED"
  | "UNSUPPORTED_MEDIA"
  /** The photo's metadata can't be read, carried over or accounted for.
   * Permanent: the same bytes fail the same way. */
  | "METADATA_NOT_PRESERVED"
  /** A location was chosen but the photo has no readable coordinates. */
  | "LOCATION_UNREADABLE"
  | "STORAGE_FETCH_FAILED"
  | "STORAGE_UPLOAD_FAILED"
  | "SIGNER_UNAVAILABLE";

/** A refusal the caller acts on, as opposed to a fault in this service. */
export class SignerError extends Error {
  constructor(
    readonly code: SignerErrorCode,
    readonly detail: string,
    readonly status: 400 | 401 | 422 | 502 = 422,
    options?: ErrorOptions,
  ) {
    super(`${code}: ${detail}`, options);
    this.name = "SignerError";
  }
}
