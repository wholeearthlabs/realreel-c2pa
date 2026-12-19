// What an upload does with location. Every uploader routes through these, so
// the user's choice means the same thing on each platform. Privacy-critical:
// anything returned as coordinates here may be signed and published.

import {
  LEGACY_EXIF_ASSERTION_LABEL,
  LEGACY_IPTC_ASSERTION_LABEL,
  METADATA_ASSERTION_LABEL,
} from "../policies/structure.js";
import type { LocationLevel } from "../policies/location.js";
import type { AssertionShape } from "../shapes/index.js";

export interface GpsCoordinates {
  latitude: number;
  longitude: number;
}

/** An EXIF object as piexifjs loads it, GPS IFD only. */
export interface ExifGpsShape {
  GPS?: Record<number, unknown>;
}

// EXIF GPS IFD tag ids.
const GPS_LATITUDE_REF = 1;
const GPS_LATITUDE = 2;
const GPS_LONGITUDE_REF = 3;
const GPS_LONGITUDE = 4;

/** Both, finite and in range. Malformed EXIF rationals yield NaN. */
function toCoordinates(latitude: unknown, longitude: unknown): GpsCoordinates | null {
  if (typeof latitude !== "number" || typeof longitude !== "number") return null;
  if (!Number.isFinite(latitude) || !Number.isFinite(longitude)) return null;
  if (Math.abs(latitude) > 90 || Math.abs(longitude) > 180) return null;
  return { latitude, longitude };
}

/** A video container's coordinates, or null when it has no usable pair. */
export function extractContainerCoordinates(
  meta: { latitude?: number; longitude?: number } | null | undefined,
): GpsCoordinates | null {
  return meta ? toCoordinates(meta.latitude, meta.longitude) : null;
}

/** A photo's EXIF coordinates, or null when it has no usable pair. */
export function extractGpsCoordinates(exif: ExifGpsShape): GpsCoordinates | null {
  const gps = exif.GPS;
  if (!gps) return null;
  const latitude = gps[GPS_LATITUDE] as [number, number][] | undefined;
  const longitude = gps[GPS_LONGITUDE] as [number, number][] | undefined;
  if (!Array.isArray(latitude) || !Array.isArray(longitude)) return null;

  const toDecimal = (dms: [number, number][]) => {
    const [deg = NaN, min = NaN, sec = NaN] = dms.map(([n, d]) => n / d);
    return deg + min / 60 + sec / 3600;
  };
  const lat = toDecimal(latitude);
  const lon = toDecimal(longitude);
  return toCoordinates(
    gps[GPS_LATITUDE_REF] === "S" ? -lat : lat,
    gps[GPS_LONGITUDE_REF] === "W" ? -lon : lon,
  );
}

export function hasGpsInExif(exif: ExifGpsShape): boolean {
  return extractGpsCoordinates(exif) !== null;
}

/** Remove the GPS IFD in place unless the user chose `precise`. */
export function applyLocationOption(exif: ExifGpsShape, option: LocationLevel): void {
  if (option === "precise") return;
  delete exif.GPS;
}

/** The assertions that can carry a capture's GPS, preferred first. */
const GPS_ASSERTION_LABELS: readonly string[] = [
  METADATA_ASSERTION_LABEL,
  LEGACY_EXIF_ASSERTION_LABEL,
  LEGACY_IPTC_ASSERTION_LABEL,
];

const GPS_FIELD_KEYS: readonly string[] = ["exif:GPSLatitude", "exif:GPSLongitude", "exif:GPSAltitude"];

/** Videos nest location here; photos carry the GPS fields flat. */
const LOCATION_CREATED_KEY = "Iptc4xmpExt:LocationCreated";

function dataCarriesGps(data: unknown): boolean {
  if (!data || typeof data !== "object") return false;
  const record = data as Record<string, unknown>;
  if (GPS_FIELD_KEYS.some((key) => record[key] !== undefined && record[key] !== null && record[key] !== "")) {
    return true;
  }
  const created = record[LOCATION_CREATED_KEY];
  return (
    Array.isArray(created) &&
    created.some((loc) => !!loc && typeof loc === "object" && Object.keys(loc).length > 0)
  );
}

/**
 * Whether a capture's signed metadata carries GPS. Presence, not parseability:
 * a value that can't be read still doesn't belong in a published manifest.
 */
export function parentAssertionsCarryGps(assertions: readonly AssertionShape[] | undefined): boolean {
  return (assertions ?? []).some(
    (a) => typeof a.label === "string" && GPS_ASSERTION_LABELS.includes(a.label) && dataCarriesGps(a.data),
  );
}

/** XMP GPSCoordinate: "40,41.3520N" or "40,41,21N". */
const XMP_COORDINATE = /^(\d{1,3}),(\d{1,2}(?:\.\d+)?)(?:,(\d{1,2}(?:\.\d+)?))?([NSEW])$/;

/** Narrower than Number(), which also accepts blank, hex and exponent text. */
const SIGNED_DECIMAL = /^[+-]?\d+(?:\.\d+)?$/;

function parseAssertionCoordinate(value: unknown, axis: "NS" | "EW"): number | null {
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (SIGNED_DECIMAL.test(text)) return Number(text);
  const xmp = XMP_COORDINATE.exec(text);
  if (!xmp) return null;
  const [, degrees, minutes, seconds = "0", hemisphere] = xmp;
  if (!axis.includes(hemisphere!) || Number(minutes) >= 60 || Number(seconds) >= 60) return null;
  const magnitude = Number(degrees) + Number(minutes) / 60 + Number(seconds) / 3600;
  return hemisphere === "S" || hemisphere === "W" ? -magnitude : magnitude;
}

/** False when a hemisphere Ref beside the value contradicts its sign: an
 * unsigned decimal with an S or W Ref would read as the wrong hemisphere. */
function agreesWithRef(value: number, ref: unknown, axis: "NS" | "EW"): boolean {
  if (ref === undefined || ref === null || ref === "") return true;
  const letter = typeof ref === "string" ? ref.trim().toUpperCase() : "";
  if (letter.length !== 1 || !axis.includes(letter)) return false;
  return letter === axis[1] ? value <= 0 : value >= 0;
}

function coordinatesIn(data: unknown): GpsCoordinates | null {
  if (!data || typeof data !== "object") return null;
  const record = data as Record<string, unknown>;
  const created = record[LOCATION_CREATED_KEY];
  for (const source of [record, Array.isArray(created) ? created[0] : undefined]) {
    if (!source || typeof source !== "object") continue;
    const fields = source as Record<string, unknown>;
    const coords = toCoordinates(
      parseAssertionCoordinate(fields["exif:GPSLatitude"], "NS"),
      parseAssertionCoordinate(fields["exif:GPSLongitude"], "EW"),
    );
    if (
      coords &&
      agreesWithRef(coords.latitude, fields["exif:GPSLatitudeRef"], "NS") &&
      agreesWithRef(coords.longitude, fields["exif:GPSLongitudeRef"], "EW")
    ) {
      return coords;
    }
  }
  return null;
}

/** The coordinates a capture's signed metadata records, or null. */
export function extractAssertionCoordinates(
  assertions: readonly AssertionShape[] | undefined,
): GpsCoordinates | null {
  for (const label of GPS_ASSERTION_LABELS) {
    for (const assertion of assertions ?? []) {
      if (assertion.label !== label) continue;
      const coords = coordinatesIn(assertion.data);
      if (coords) return coords;
    }
  }
  return null;
}

/**
 * The capture assertions to redact, one `c2pa.redacted` action each, or [] for
 * none. Every GPS-capable one present is returned, repeats included: any left
 * out would stay in the published manifest.
 *
 * `parentAssertionHasGps: null` means unknown and still redacts. A null label
 * set skips, because the engine throws on an absent label.
 */
export function selectRedactParentAssertionLabels(
  option: LocationLevel,
  parentAssertionHasGps: boolean | null,
  parentAssertionLabels: ReadonlySet<string> | null,
): string[] {
  if (option === "precise" || parentAssertionHasGps === false || !parentAssertionLabels) return [];
  return GPS_ASSERTION_LABELS.flatMap((gpsLabel) =>
    [...parentAssertionLabels].filter((l) => l === gpsLabel || l.startsWith(`${gpsLabel}__`)),
  );
}

/**
 * The coordinates the signed place label is looked up from, or null for no
 * label. `captureCoords` is the capture's own location, never the uploader's.
 */
export function selectLocationLabelCoordinates(
  option: LocationLevel,
  captureCoords: GpsCoordinates | null,
): GpsCoordinates | null {
  return option === "none" ? null : captureCoords;
}

export interface VideoLocationPlan {
  /** The container's coordinates, else those the signed metadata records. */
  captureCoords: GpsCoordinates | null;
  /** Coordinates to sign into the upload (precise only), or null. */
  signedGps: GpsCoordinates | null;
  /** Whether the published file's container GPS is removed. */
  stripGPS: boolean;
}

/**
 * A video upload's location plan. The published bytes keep GPS only for a
 * precise upload whose container holds the coordinates being signed: the
 * verifier rejects a file carrying coordinates no signed assertion does.
 */
export function selectVideoLocation(
  option: LocationLevel,
  containerCoords: GpsCoordinates | null,
  signedCoords: GpsCoordinates | null,
): VideoLocationPlan {
  const captureCoords = containerCoords ?? signedCoords;
  return {
    captureCoords,
    signedGps: option === "precise" ? captureCoords : null,
    stripGPS: !(option === "precise" && containerCoords !== null),
  };
}
