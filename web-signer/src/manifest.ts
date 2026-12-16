// The Stage 2 manifest, written to the same rules as the app's native modules
// (native/ios/PhotoAttestModule.swift, buildUploadManifestJSON). Differences: no
// device attestation, no uploading-device fields, and `org.realreel.web_upload`.

import type { Manifest } from "@contentauth/c2pa-types";
import { METADATA_ASSERTION_LABEL, type LocationLevel } from "@realreel/c2pa-trust-core";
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
export const WEB_UPLOAD_LABEL = "org.realreel.web_upload";

export interface UploadDetails {
  title: string;
  version: string;
  capture: Extract<CaptureGateResult, { ok: true }>;
  edits: PhotoEdits;
  photo: ProcessedPhoto;
  location: LocationLevel;
  locationLabel: string | null;
  /** The capture's coordinates; signed only for a precise post. */
  coordinates: GpsCoordinates | null;
  /** Single-use value the caller burns when the upload is posted. */
  challenge: string;
}

export function buildUploadManifest(upload: UploadDetails): Manifest {
  const { capture, edits, photo, location, locationLabel, coordinates } = upload;

  const actions: object[] = [];
  const orientation = orientationAction(
    edits.rotation,
    edits.mirrored,
    stage2DigitalSourceType(capture.parentDigitalSourceType),
  );
  if (orientation) actions.push(orientation);
  actions.push(
    {
      action: "c2pa.resized.proportional",
      parameters: { "org.realreel.width": photo.width, "org.realreel.height": photo.height },
    },
    {
      action: "c2pa.transcoded",
      parameters: { "org.realreel.quality": JPEG_QUALITY, "org.realreel.format": "image/jpeg" },
    },
  );
  if (photo.removedMetadata.length > 0) {
    actions.push({
      action: "c2pa.edited.metadata",
      parameters: { "org.realreel.removed": photo.removedMetadata },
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
      data: metadataAssertion(photo, location === "precise" ? coordinates : null),
    },
    ...(locationLabel ? [{ label: "org.realreel.upload", data: { locationLabel } }] : []),
    { label: WEB_UPLOAD_LABEL, data: { challenge: upload.challenge } },
  ].map((assertion) => ({ ...assertion, created: true }));

  return {
    claim_generator: `${APP_NAME}/${upload.version}`,
    claim_generator_info: [
      { name: APP_NAME, version: upload.version, specVersion: C2PA_SPEC_VERSION },
    ],
    format: "image/jpeg",
    title: upload.title,
    assertions,
    ...(redactions.length > 0 ? { redactions } : {}),
  } as unknown as Manifest;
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
function metadataAssertion(
  photo: ProcessedPhoto,
  gps: GpsCoordinates | null,
): Record<string, unknown> {
  const { ImageIFD, ExifIFD } = piexif;
  const image: NonNullable<ExifDict["0th"]> = photo.exif?.["0th"] ?? {};
  const exif: NonNullable<ExifDict["Exif"]> = photo.exif?.Exif ?? {};
  const fields: Record<string, unknown> = {
    "@context": METADATA_CONTEXT,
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
