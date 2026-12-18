// The Stage 2 manifest, written to the same rules as the app's native modules
// (native/ios/PhotoAttestModule.swift, buildUploadManifestJSON) and, for the
// edits it lists, its uploadMedia.ts. Differences: no device attestation, no
// uploading-device fields, and `org.realreel.web_upload`.

import type { Manifest } from "@contentauth/c2pa-types";
import {
  METADATA_ASSERTION_LABEL,
  WEB_UPLOAD_LABEL,
  type LocationLevel,
} from "@realreel/c2pa-trust-core";
import {
  orientationAction,
  selectRedactParentAssertionLabels,
  stage2DigitalSourceType,
  type CaptureGateResult,
  type GpsCoordinates,
} from "@realreel/c2pa-trust-core/upload";
import piexif, { type ExifDict } from "piexifjs";
import { JPEG_QUALITY, type PhotoEdits, type ProcessedPhoto } from "./photo.js";

const APP_NAME = "RealReel";
const C2PA_SPEC_VERSION = "2.4.0";
/** Names the claim thumbnail of a video. The engine makes a photo's itself. */
export const COVER_RESOURCE = "cover.jpg";
const VIDEO_THUMBNAIL = { thumbnail: { format: "image/jpeg", identifier: COVER_RESOURCE } };
const TO_MP4 = { action: "c2pa.transcoded", parameters: { "org.realreel.format": "video/mp4" } };

type Capture = Extract<CaptureGateResult, { ok: true }>;

/** What was made from the capture, as its manifest declares it. */
export interface Declared {
  format: "image/jpeg" | "video/mp4";
  /** Actions for what was done to the picture, in order. */
  edits: object[];
  /** What the original carried and the output does not. */
  removedMetadata: string[];
  /** The output's own metadata. */
  metadata: Record<string, unknown>;
}

export interface UploadDetails {
  title: string;
  version: string;
  capture: Capture;
  declared: Declared;
  location: LocationLevel;
  locationLabel: string | null;
  /** Single-use value the caller burns when the upload is posted. */
  challenge: string;
}

export function buildUploadManifest(upload: UploadDetails): Manifest {
  const { capture, declared, location, locationLabel } = upload;

  const actions = [...declared.edits];
  if (declared.removedMetadata.length > 0) {
    actions.push({
      action: "c2pa.edited.metadata",
      parameters: { "org.realreel.removed": declared.removedMetadata },
    });
  }
  // Aimed at the capture, beneath any timestamp Update Manifest.
  const redactions = selectRedactParentAssertionLabels(
    location,
    capture.parentAssertionHasGps,
    capture.assertionLabels,
  ).map((label) => `self#jumbf=/c2pa/${capture.captureLabel}/c2pa.assertions/${label}`);
  for (const uri of redactions) {
    actions.push({
      action: "c2pa.redacted",
      reason: "c2pa.PII.present",
      description: "GPS",
      parameters: { redacted: uri },
    });
  }

  const assertions = [
    { label: "c2pa.actions.v2", data: { actions, allActionsIncluded: true } },
    {
      label: METADATA_ASSERTION_LABEL,
      data: { "@context": METADATA_CONTEXT, ...declared.metadata },
    },
    ...(locationLabel ? [{ label: "org.realreel.upload", data: { locationLabel } }] : []),
    { label: WEB_UPLOAD_LABEL, data: { challenge: upload.challenge } },
  ].map((assertion) => ({ ...assertion, created: true }));

  return {
    claim_generator: `${APP_NAME}/${upload.version}`,
    claim_generator_info: [
      { name: APP_NAME, version: upload.version, specVersion: C2PA_SPEC_VERSION },
    ],
    format: declared.format,
    title: upload.title,
    assertions,
    ...(declared.format === "video/mp4" ? VIDEO_THUMBNAIL : {}),
    ...(redactions.length > 0 ? { redactions } : {}),
  } as unknown as Manifest;
}

/** A shared copy: the post with the watermark drawn on it. The engine adds
 * `c2pa.opened` for the post, its parent. */
export function buildCopyManifest(
  format: Declared["format"],
  title: string,
  version: string,
  removedMetadata: string[],
): Manifest {
  const actions: object[] = [
    {
      action: "c2pa.edited",
      description: "Visible RealReel watermark",
      // A change made by algorithm without changing the main content (IPTC).
      digitalSourceType: "http://cv.iptc.org/newscodes/digitalsourcetype/algorithmicallyEnhanced",
    },
    // A photo is re-encoded under the watermark alone.
    ...(format === "video/mp4" ? [TO_MP4] : []),
  ];
  if (removedMetadata.length > 0) {
    actions.push({
      action: "c2pa.edited.metadata",
      parameters: { "org.realreel.removed": removedMetadata },
    });
  }
  return {
    claim_generator: `${APP_NAME}/${version}`,
    claim_generator_info: [{ name: APP_NAME, version, specVersion: C2PA_SPEC_VERSION }],
    format,
    title,
    assertions: [
      { label: "c2pa.actions.v2", data: { actions, allActionsIncluded: true }, created: true },
    ],
    ...(format === "video/mp4" ? VIDEO_THUMBNAIL : {}),
  } as unknown as Manifest;
}

const orientation = (capture: Capture, rotation: number, mirrored: boolean) =>
  orientationAction(rotation, mirrored, stage2DigitalSourceType(capture.parentDigitalSourceType));

const resized = ({ width, height }: { width: number; height: number }) => ({
  action: "c2pa.resized.proportional",
  parameters: { "org.realreel.width": width, "org.realreel.height": height },
});

/** `gps` is signed only for a precise post. */
export function declarePhoto(
  capture: Capture,
  edits: PhotoEdits,
  photo: ProcessedPhoto,
  gps: GpsCoordinates | null,
): Declared {
  return {
    format: "image/jpeg",
    edits: [
      orientation(capture, edits.rotation, edits.mirrored),
      resized(photo),
      {
        action: "c2pa.transcoded",
        parameters: { "org.realreel.quality": JPEG_QUALITY, "org.realreel.format": "image/jpeg" },
      },
    ].filter((edit) => edit !== null),
    removedMetadata: photo.removedMetadata,
    metadata: photoMetadata(photo, gps),
  };
}

export function declareVideo(
  capture: Capture,
  /** Null when the clip is the whole video. */
  trim: { start: number; end: number } | null,
  rotation: number,
  clip: { width: number; height: number; duration: number; resized: boolean },
  creationTime: string | null,
  removedMetadata: string[],
  gps: GpsCoordinates | null,
): Declared {
  return {
    format: "video/mp4",
    edits: [
      trim && {
        action: "c2pa.trimmed",
        digitalSourceType: stage2DigitalSourceType(capture.parentDigitalSourceType),
        parameters: { "org.realreel.start": trim.start, "org.realreel.end": trim.end },
      },
      orientation(capture, rotation, false),
      clip.resized ? resized(clip) : null,
      TO_MP4,
    ].filter((edit) => edit !== null),
    removedMetadata,
    metadata: {
      ...(creationTime ? { "dc:date": creationTime } : {}),
      "xmpDM:duration": clip.duration,
      ...(gps
        ? {
            "Iptc4xmpExt:LocationCreated": [
              { "exif:GPSLatitude": gps.latitude, "exif:GPSLongitude": gps.longitude },
            ],
          }
        : {}),
    },
  };
}

// Each URI must match the engine's own list, or validators reject the claim.
const METADATA_CONTEXT = {
  dc: "http://purl.org/dc/elements/1.1/",
  exif: "http://ns.adobe.com/exif/1.0/",
  exifEX: "http://cipa.jp/exif/1.0/",
  tiff: "http://ns.adobe.com/tiff/1.0/",
  xmpDM: "http://ns.adobe.com/xmp/1.0/DynamicMedia/",
  Iptc4xmpExt: "http://iptc.org/std/Iptc4xmpExt/2008-02-29/",
};

/** Describes the output file, from the EXIF written into it. Only these fields:
 * c2pa.metadata allows a fixed list, and the app signs this subset of it. */
function photoMetadata(
  photo: ProcessedPhoto,
  gps: GpsCoordinates | null,
): Record<string, unknown> {
  const { ImageIFD, ExifIFD } = piexif;
  const image: NonNullable<ExifDict["0th"]> = photo.exif?.["0th"] ?? {};
  const exif: NonNullable<ExifDict["Exif"]> = photo.exif?.Exif ?? {};
  const fields: Record<string, unknown> = {
    "tiff:Make": text(image[ImageIFD.Make]),
    "tiff:Model": text(image[ImageIFD.Model]),
    "tiff:Software": text(image[ImageIFD.Software]),
    "tiff:Orientation": integer(image[ImageIFD.Orientation]),
    "tiff:DateTime": text(image[ImageIFD.DateTime]),
    "tiff:ImageWidth": photo.width,
    "tiff:ImageLength": photo.height,
    "exif:DateTimeOriginal": text(exif[ExifIFD.DateTimeOriginal]),
    "exif:ExposureTime": rational(exif[ExifIFD.ExposureTime]),
    "exif:FNumber": rational(exif[ExifIFD.FNumber]),
    "exif:ISOSpeedRatings": integer(exif[ExifIFD.ISOSpeedRatings]),
    "exif:FocalLength": rational(exif[ExifIFD.FocalLength]),
    "exif:WhiteBalance": integer(exif[ExifIFD.WhiteBalance]),
    "exif:Flash": integer(exif[ExifIFD.Flash]),
    "exifEX:LensMake": text(exif[ExifIFD.LensMake]),
    "exifEX:LensModel": text(exif[ExifIFD.LensModel]),
  };
  if (gps) {
    fields["exif:GPSLatitude"] = xmpCoordinate(gps.latitude, "N", "S");
    fields["exif:GPSLongitude"] = xmpCoordinate(gps.longitude, "E", "W");
  }
  return Object.fromEntries(Object.entries(fields).filter(([, value]) => value !== undefined));
}

// piexifjs gives ASCII values one char per byte, shorts as a number or a list,
// and rationals as [numerator, denominator].
function text(value: unknown): string | undefined {
  if (typeof value !== "string") return undefined;
  return Buffer.from(value, "latin1").toString("utf8").replace(/\0+$/, "") || undefined;
}

function integer(value: unknown): number | undefined {
  const first: unknown = Array.isArray(value) ? value[0] : value;
  return typeof first === "number" ? first : undefined;
}

function rational(value: unknown): number | undefined {
  if (!Array.isArray(value) || typeof value[0] !== "number" || !value[1]) return undefined;
  return value[0] / value[1];
}

/** XMP GPSCoordinate: "DD,MM.mmmmH". */
function xmpCoordinate(value: number, positive: string, negative: string): string {
  const absolute = Math.abs(value);
  let degrees = Math.trunc(absolute);
  let minutes = (absolute - degrees) * 60;
  if (minutes >= 59.99995) {
    degrees += 1;
    minutes = 0;
  }
  return `${degrees},${minutes.toFixed(4)}${value >= 0 ? positive : negative}`;
}
