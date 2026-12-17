// What is done with a video. The original stays on disk because it can be 5 GB.
// The checks and rules are the photo's (signer.ts); FFmpeg's part is the
// transcoder's.

import { open } from "node:fs/promises";
import type { LocationLevel } from "@realreel/c2pa-trust-core";
import {
  selectLocationLabelCoordinates,
  selectVideoLocation,
} from "@realreel/c2pa-trust-core/upload";
import { sniffContainer, type TrustConfig } from "@realreel/verifier/original";
import { SignerError } from "./errors.js";
import { buildUploadManifest, declareVideo } from "./manifest.js";
import { placeLabel } from "./place-label.js";
import { signManifest } from "./sign-manifest.js";
import {
  acceptOriginal,
  answerCheck,
  type Capture,
  type CheckResult,
  type SignerDeps,
} from "./signer.js";
import { makeClip, makeStills, type Stills } from "./transcoder.js";
import { COMMENT_KEY, LOCATION_KEY, readVideoMetadata } from "./video-metadata.js";

export interface VideoFile {
  path: string;
  mimeType: "video/mp4" | "video/quicktime";
  title: string;
}

async function acceptVideo(
  { path, mimeType }: VideoFile,
  { trustConfig }: SignerDeps,
  networkRevocation: boolean,
): Promise<Capture> {
  const file = await open(path);
  const start = Buffer.alloc(12);
  await file.read(start).finally(() => file.close());
  if (sniffContainer(start) !== "isobmff") {
    throw new SignerError("UNSUPPORTED_MEDIA", "only MP4 and MOV videos are supported");
  }
  return acceptOriginal({ path, mimeType }, trustConfig, { networkRevocation });
}

/** Checks a video by its outline: the file without its media data. Finds all but a
 * change to that data, which is why `signVideo` checks the whole file. */
export function checkOutline(
  outline: { buffer: Buffer; mimeType: VideoFile["mimeType"] },
  trustConfig: TrustConfig,
): Promise<CheckResult<{ duration: number }>> {
  return answerCheck(async () => {
    const capture = await acceptOriginal(outline, trustConfig, {
      networkRevocation: false,
      outline: true,
    });
    const { coordinates, width, height, duration } = await readVideoMetadata(outline.buffer);
    const hasGps = (coordinates ?? capture.parentAssertionCoords) !== null;
    return { ok: true, hasGps, width, height, duration };
  });
}

/** Pictures to trim by, for a browser that can't play the video. */
export async function videoStills(
  original: VideoFile,
  deps: SignerDeps,
  signal: AbortSignal,
): Promise<{ sheet: Buffer; stills: Stills }> {
  await acceptVideo(original, deps, false);
  return makeStills(deps.transcoderUrl, original.path, signal);
}

export interface VideoEdits {
  /** Null keeps the whole video. */
  clip: { start: number; end: number } | null;
  /** Clockwise. */
  rotation: 0 | 90 | 180 | 270;
  /** The cover frame, in seconds into the original. */
  cover: number;
}

export interface SignVideoRequest {
  original: VideoFile;
  outputTitle: string;
  edits: VideoEdits;
  location: LocationLevel;
  challenge: string;
}

export interface SignedVideo {
  mp4: Buffer;
  cover: Buffer;
  width: number;
  height: number;
  duration: number;
  locationLabel: string | null;
}

/** Throws SignerError or the verifier's VerifyError on a video it won't sign. */
export async function signVideo(
  request: SignVideoRequest,
  deps: SignerDeps,
  signal: AbortSignal,
): Promise<SignedVideo> {
  const capture = await acceptVideo(request.original, deps, deps.networkRevocation);
  return signGatedVideo(request, capture, deps, signal);
}

/** Everything after the checks. */
export async function signGatedVideo(
  { original, outputTitle, edits, location, challenge }: SignVideoRequest,
  capture: Capture,
  deps: SignerDeps,
  signal: AbortSignal,
): Promise<SignedVideo> {
  const source = await readVideoMetadata(original.path);
  const { start, end } = edits.clip ?? { start: 0, end: source.duration };
  // A browser can measure the same video a frame or two shorter.
  if (!(start < end && start < source.duration && end - start <= deps.maxClipSeconds + 0.1)) {
    throw new SignerError("BAD_REQUEST", `a clip from ${start} to ${end} of ${source.duration} s`, 400);
  }
  const trim = start > 0 || end < source.duration ? { start, end } : null;

  const plan = selectVideoLocation(location, source.coordinates, capture.parentAssertionCoords);
  // Signing without the location the person chose would be silent.
  if (location !== "none" && !plan.captureCoords) {
    throw new SignerError("LOCATION_UNREADABLE", `location '${location}' but no GPS could be read`);
  }
  const request = {
    clip: trim,
    rotation: edits.rotation,
    cover: edits.cover,
    creationTime: source.creationTime,
    tags: {
      ...(source.comment ? { [COMMENT_KEY]: source.comment } : {}),
      ...(plan.stripGPS ? {} : { [LOCATION_KEY]: source.locationText! }),
    },
  };
  const clip = await makeClip(deps.transcoderUrl, original.path, request, signal);
  // Read from the finished file: only it shows what was really kept.
  const kept = (await readVideoMetadata(clip.video)).names;
  if (plan.stripGPS && kept.has("location")) throw new Error("the clip still holds a location");

  const labelAt = selectLocationLabelCoordinates(location, plan.captureCoords);
  const locationLabel = labelAt && (await placeLabel(labelAt, deps.geocodingApiKey));
  const mp4 = await signManifest(
    {
      manifest: buildUploadManifest({
        title: outputTitle,
        version: deps.version,
        capture,
        declared: declareVideo(
          capture,
          trim,
          edits.rotation,
          clip,
          source.creationTime,
          [...source.names].filter((name) => !kept.has(name)).sort(),
          plan.signedGps,
        ),
        location,
        locationLabel,
        challenge,
      }),
      original: { asset: { path: original.path, mimeType: original.mimeType }, title: original.title },
      output: { buffer: clip.video, mimeType: "video/mp4" },
      cover: clip.cover,
      trustAnchorsPem: deps.trustConfig.trustAnchorsBundle,
      key: deps.key,
    },
    deps.timestampAuthorities,
  );
  const { cover, width, height, duration } = clip;
  return { mp4, cover, width, height, duration, locationLabel };
}
