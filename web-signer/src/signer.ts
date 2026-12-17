// The checks every original passes, and what `check` and `sign` do with a
// photo's bytes. Videos are in video.ts, the HTTP and storage side in server.ts.

import type { LocationLevel } from "@realreel/c2pa-trust-core";
import {
  evaluateCaptureForUpload,
  selectLocationLabelCoordinates,
  type CaptureGateResult,
} from "@realreel/c2pa-trust-core/upload";
import {
  enforceOriginal,
  readOriginalStore,
  sniffContainer,
  VerifyError,
  type MediaAsset,
  type TrustConfig,
  type VerifyErrorCode,
} from "@realreel/verifier/original";
import { SignerError, type SignerErrorCode } from "./errors.js";
import { buildUploadManifest, declarePhoto } from "./manifest.js";
import {
  displayDimensions,
  processPhoto,
  readPhotoMetadata,
  type PhotoEdits,
} from "./photo.js";
import { placeLabel } from "./place-label.js";
import { signManifest } from "./sign-manifest.js";
import type { SigningKey } from "./signing-key.js";

export interface SignerDeps {
  trustConfig: TrustConfig;
  networkRevocation: boolean;
  key: SigningKey;
  geocodingApiKey: string | undefined;
  transcoderUrl: string;
  /** On Cloud Run, a Google ID token for each call to the transcoder, whose
   * Cloud Run IAM check needs it. */
  idToken?: (audience: string) => Promise<string>;
  /** Longest clip a video post may have, in seconds. */
  maxClipSeconds: number;
  /** This service's version, signed into the claim. */
  version: string;
  /** Overridden in tests. An undefined entry signs without a timestamp. */
  timestampAuthorities?: readonly (string | undefined)[];
}

export type Capture = Extract<CaptureGateResult, { ok: true }>;

/** The app's preflight gate, then the verifier's checks of the capture. Nothing
 * else may parse the file until both pass. Throws SignerError or VerifyError. */
export async function acceptOriginal(
  asset: MediaAsset,
  trustConfig: TrustConfig,
  { networkRevocation, outline }: { networkRevocation: boolean; outline?: boolean },
): Promise<Capture> {
  const store = await readOriginalStore(asset, trustConfig, outline).catch((e: unknown) => {
    throw new SignerError("MANIFEST_MALFORMED", String(e));
  });
  if (!store) throw new SignerError("NO_C2PA_MANIFEST", "the file has no C2PA manifest");
  const capture = evaluateCaptureForUpload(store);
  if (!capture.ok) throw new SignerError(capture.reason, capture.detail);
  await enforceOriginal({ store, asset, trustConfig, networkRevocation, outline });
  return capture;
}

function acceptPhoto(original: Buffer, trustConfig: TrustConfig, networkRevocation: boolean): Promise<Capture> {
  if (sniffContainer(original) !== "jpeg") {
    throw new SignerError("UNSUPPORTED_MEDIA", "only JPEG photos are supported");
  }
  return acceptOriginal({ buffer: original, mimeType: "image/jpeg" }, trustConfig, { networkRevocation });
}

export type CheckResult<T> =
  | ({ ok: true; hasGps: boolean; width: number; height: number } & T)
  | { ok: false; reason: SignerErrorCode | VerifyErrorCode; detail: string | undefined };

/** Runs a check, whose refusal is an answer like any other. Checks are offline:
 * only signing asks a camera vendor about revocation. */
export async function answerCheck<T extends object>(
  check: () => Promise<Extract<CheckResult<T>, { ok: true }>>,
): Promise<CheckResult<T>> {
  try {
    return await check();
  } catch (e) {
    if (!(e instanceof SignerError || e instanceof VerifyError)) throw e;
    return { ok: false, reason: e.code, detail: e.detail };
  }
}

export function checkPhoto(original: Buffer, trustConfig: TrustConfig): Promise<CheckResult<object>> {
  return answerCheck(async () => {
    await acceptPhoto(original, trustConfig, false);
    const hasGps = readPhotoMetadata(original).coordinates !== null;
    return { ok: true, hasGps, ...(await displayDimensions(original)) };
  });
}

export interface SignPhotoRequest {
  original: { bytes: Buffer; title: string };
  outputTitle: string;
  edits: PhotoEdits;
  location: LocationLevel;
  challenge: string;
}

export interface SignedPhoto {
  jpeg: Buffer;
  width: number;
  height: number;
  locationLabel: string | null;
}

/** Throws SignerError or the verifier's VerifyError on a photo it won't sign. */
export async function signPhoto(request: SignPhotoRequest, deps: SignerDeps): Promise<SignedPhoto> {
  const { trustConfig, networkRevocation } = deps;
  const capture = await acceptPhoto(request.original.bytes, trustConfig, networkRevocation);
  return signGatedPhoto(request, capture, deps);
}

/** Everything after the checks. */
export async function signGatedPhoto(
  { original, outputTitle, edits, location, challenge }: SignPhotoRequest,
  capture: Capture,
  deps: SignerDeps,
): Promise<SignedPhoto> {
  const metadata = readPhotoMetadata(original.bytes);
  // Signing without the location the person chose would be silent.
  if (location !== "none" && !metadata.coordinates) {
    throw new SignerError("LOCATION_UNREADABLE", `location '${location}' but no GPS could be read`);
  }
  const photo = await processPhoto(original.bytes, metadata, edits, location);
  const labelAt = selectLocationLabelCoordinates(location, metadata.coordinates);
  const locationLabel = labelAt && (await placeLabel(labelAt, deps.geocodingApiKey));
  const jpeg = await signManifest(
    {
      manifest: buildUploadManifest({
        title: outputTitle,
        version: deps.version,
        capture,
        declared: declarePhoto(
          capture,
          edits,
          photo,
          location === "precise" ? metadata.coordinates : null,
        ),
        location,
        locationLabel,
        challenge,
      }),
      original: { asset: { buffer: original.bytes, mimeType: "image/jpeg" }, title: original.title },
      output: { buffer: photo.jpeg, mimeType: "image/jpeg" },
      trustAnchorsPem: deps.trustConfig.trustAnchorsBundle,
      key: deps.key,
    },
    deps.timestampAuthorities,
  );
  return { jpeg, width: photo.width, height: photo.height, locationLabel };
}
