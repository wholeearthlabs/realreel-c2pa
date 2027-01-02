// Derive the displayed photo/video metadata from the VERIFIED upload — the
// single trust boundary for those values. The edge function inserts exactly
// what this returns; nothing the client sends. Two sources, one uniform output
// (DerivedMetadata):
//
//   1. The validated bytes, byte-probed (photos: exifr; video: ffprobe, since
//      the moov-box technical fields aren't in the manifest). The bytes are
//      hash-bound by the already-verified manifest, so the probe is trustworthy
//      to the same ceiling as an assertion.
//   2. The signed assertions, which a byte probe must NOT override:
//        - lat/lon: ONLY from the signed metadata assertion (c2pa.metadata;
//          legacy stds.exif / stds.iptc for pre-cutover signers). The
//          signer writes GPS only for "precise"; absence = not shared. GPS is
//          also SCRUBBED from the byte probe (GPS_SCRUB) so a byte-level leak
//          — e.g. ffprobe's container `location` atom — can't resurrect it.
//        - location string: from the signed org.realreel.upload `locationLabel`
//          (general + precise). The client reverse-geocodes; we just sign it.
//          The verifier makes no outbound call.
//
// Honesty bound: this raises trust to "unaltered, from an enrolled device", NOT
// "camera-attested" — the assertions are authored at Stage 2 by the app from
// the file it built (a tampered-but-attested build could still sign false
// metadata; that residual is gated by App Attest / Play Integrity).

import exifr from "exifr";
import { sniffContainer } from "./container-sniff.js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { writeFile, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import {
  METADATA_ASSERTION_LABEL,
  LEGACY_EXIF_ASSERTION_LABEL,
  LEGACY_IPTC_ASSERTION_LABEL,
} from "@realreel/c2pa-trust-core";
import type { ManifestShape, AssertionShape } from "./c2pa-shape.js";

const execFileAsync = promisify(execFile);

export interface DerivedEntry {
  label: string;
  value: string;
}

export interface DerivedMetadata {
  /** [{label,value}] in the shape shared/mediaDetails.ts consumes. Labels are
   *  the parser's native keys; the display layer keys off their normalized
   *  form. */
  entries: DerivedEntry[];
  /** Signed precise latitude (decimal degrees), or null when not shared. */
  latitude: number | null;
  /** Signed precise longitude (decimal degrees), or null when not shared. */
  longitude: number | null;
  /** Signed city/state label (general + precise), or null. */
  location: string | null;
  /** The media.metadata_type column value (display keys off media.is_video). */
  metadataType: "exif" | "video";
  /** Did the FILE BYTES carry GPS (EXIF / container atom)? Presence only — the
   *  value is never read (coords come from the assertion). Null when a video
   *  couldn't be probed. Feeds the location-privacy backstop. */
  bytesHadGps: boolean | null;
}

// A byte-probe field whose key matches this is dropped from `entries`: GPS is
// authoritative from the signed assertion only (see module header). Tested
// against the raw probe key, case-insensitive. "iso6709" (not bare "iso") so the
// EXIF "ISO" sensitivity tag is NOT scrubbed.
// latitude/longitude/altitude (\b-anchored): exifr emits these bare decimal-
// degree keys even with gps:false, and they match none of the tokens above. The
// anchors keep us from scrubbing the EXIF ISO-sensitivity tags
// ISOSpeedLatitudeyyy/zzz (which embed "Latitude") — same care as iso6709.
const GPS_SCRUB = /location|gps|coordinate|iso6709|xyz|geo|\blatitude\b|\blongitude\b|\baltitude\b/i;

// Some camera pipelines (e.g. Pixel HDR+) stash binary blobs under string-typed
// EXIF tags; control bytes (bar tab/LF/CR) make postgres jsonb reject the INSERT
// and render as garbage, so such a string is dropped whole. Shared with
// sanitize.ts's TSA-name lift.
// eslint-disable-next-line no-control-regex
export const CONTROL_BYTES = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;

/** Find an assertion's `data` payload by label in a manifest. */
function assertionData(
  manifest: ManifestShape | undefined,
  label: string,
): Record<string, unknown> | undefined {
  const a = manifest?.assertions?.find(
    (x: AssertionShape) => x.label === label,
  );
  const data = a?.data;
  return data && typeof data === "object" ? (data as Record<string, unknown>) : undefined;
}

/** Coerce a manifest GPS value to a finite, in-range signed decimal degree, or
 *  null. Two accepted forms:
 *  - XMP GPSCoordinate strings ("34,16.8548N" or "34,16,52N") — the
 *    c2pa.metadata form; the trailing hemisphere letter carries direction.
 *  - Signed decimals (numbers or numeric strings) — the legacy stds.exif /
 *    stds.iptc form and the nested video LocationCreated form; the sign
 *    carries direction, so the EXIF *Ref letters are cosmetic and never
 *    re-applied (re-applying would double-negate the southern/western
 *    hemisphere).
 *
 *  Fails closed on malformed XMP: the hemisphere letter must belong to the
 *  axis being parsed ("34,16.85W" in a latitude field would otherwise
 *  silently flip sign) and minutes/seconds must be < 60 ("34,99.9N" would
 *  otherwise resolve to a wrong-but-in-range 35.665). A wrong published
 *  map pin is worse than no pin. */
function toCoord(v: unknown, max: number, hemispheres: "NS" | "EW"): number | null {
  let n: number;
  if (typeof v === "number") n = v;
  else if (typeof v === "string" && v.trim() !== "") {
    const xmp = /^(\d{1,3}),(\d{1,2}(?:\.\d+)?)(?:,(\d{1,2}(?:\.\d+)?))?([NSEW])$/.exec(v.trim());
    if (xmp) {
      const min = Number(xmp[2]);
      const sec = xmp[3] === undefined ? 0 : Number(xmp[3]);
      const hemi = xmp[4];
      if (!hemispheres.includes(hemi) || min >= 60 || sec >= 60) return null;
      n = Number(xmp[1]) + min / 60 + sec / 3600;
      if (hemi === "S" || hemi === "W") n = -n;
    } else {
      // Number() (not parseFloat) so trailing garbage like "34.0abc" rejects;
      // the empty string is guarded above, since Number("") is 0.
      n = Number(v);
    }
  } else n = NaN;
  if (!Number.isFinite(n) || Math.abs(n) > max) return null;
  return n;
}

/** Gate a coordinate pair: both present or both null (a half pair = absent). */
function coordPair(lat: number | null, lon: number | null): {
  latitude: number | null;
  longitude: number | null;
} {
  const complete = lat != null && lon != null;
  return { latitude: complete ? lat : null, longitude: complete ? lon : null };
}

// Bound on the place label that reaches media.location + the public embed. A
// real "City, Region, Country" is well under this; longer is pathological.
const MAX_LOCATION_LABEL = 120;

// Cap every derived entry value — keeps a pathological comment/tag out of the
// media.metadata jsonb. No legit display value approaches this.
const MAX_ENTRY_VALUE = 512;

/** The signed city/state label from org.realreel.upload, or null. Sanitized to
 *  the same bar as every other displayed value (the verifier is the single
 *  trust boundary): a control-byte-bearing label — only reachable via a
 *  tampered build — is dropped (a NUL would fail the postgres `text` INSERT and
 *  the rest render as garbage), and the length is clamped. */
function readLocationLabel(active: ManifestShape | undefined): string | null {
  const up = assertionData(active, "org.realreel.upload");
  const label = up?.["locationLabel"];
  if (typeof label !== "string") return null;
  const trimmed = label.trim();
  if (!trimmed || CONTROL_BYTES.test(trimmed)) return null;
  return trimmed.slice(0, MAX_LOCATION_LABEL);
}

/** Format a raw exifr value to a display string, or null to drop the entry:
 *  numbers stringified, blank/control-byte/non-scalar dropped, output clamped.
 *  @internal exported for tests */
export function formatExifValue(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  if (typeof v === "number") return Number.isFinite(v) ? String(v) : null;
  if (typeof v === "string") {
    const t = v.trim();
    if (t.length === 0 || CONTROL_BYTES.test(t)) return null;
    return t.slice(0, MAX_ENTRY_VALUE);
  }
  // exifr with reviveValues:false keeps EXIF dates as "YYYY:MM:DD HH:MM:SS"
  // strings; this guards an unexpected Date all the same.
  if (v instanceof Date) {
    const p = (n: number) => String(n).padStart(2, "0");
    return (
      `${v.getUTCFullYear()}:${p(v.getUTCMonth() + 1)}:${p(v.getUTCDate())} ` +
      `${p(v.getUTCHours())}:${p(v.getUTCMinutes())}:${p(v.getUTCSeconds())}`
    );
  }
  // Arrays / byte-maps (e.g. ExifVersion) / objects — nothing a viewer renders.
  return null;
}

/**
 * Strip the 8-byte EXIF UserComment character-code prefix — "ASCII\0\0\0",
 * "UNICODE\0", "JIS\0\0\0\0\0", or 8 NULs. exifr leaves it on the value, where
 * its NULs would trip formatExifValue's CONTROL_BYTES guard and drop the
 * comment. No-op when no recognised prefix is present.
 * @internal exported for tests
 */
export function stripExifCommentPrefix(v: string): string {
  const PREFIXES = ["ASCII\0\0\0", "UNICODE\0", "JIS\0\0\0\0\0", "\0\0\0\0\0\0\0\0"];
  for (const prefix of PREFIXES) {
    if (v.startsWith(prefix)) return v.slice(prefix.length);
  }
  return v;
}

/**
 * Photo: byte-probe EXIF with exifr (gps:false — we never read coordinates from
 * the bytes), build display entries, take lat/lon from the signed stds.exif
 * assertion and the location label from org.realreel.upload.
 */
async function derivePhotoMetadata(
  assetBytes: Buffer,
  active: ManifestShape | undefined,
): Promise<DerivedMetadata> {
  // exifr accepts boolean block toggles at runtime, but its bundled .d.ts types
  // them as object-only — cast to the parse() parameter type.
  const exifrOptions = {
    tiff: true,
    ifd0: true,
    exif: true,
    interop: true,
    ifd1: false,
    gps: false, // coordinates come from the signed assertion, never here
    makerNote: false, // raw firmware binary
    userComment: true,
    sanitize: true, // pinned (its default): drops translated/pointer dup keys
    mergeOutput: true,
    translateKeys: true,
    translateValues: true,
    reviveValues: false, // keep EXIF dates as parseable strings, numbers raw
  } as unknown as Parameters<typeof exifr.parse>[1];

  let parsed: Record<string, unknown> = {};
  try {
    parsed = ((await exifr.parse(assetBytes, exifrOptions)) as Record<string, unknown> | undefined) ?? {};
  } catch {
    // No/malformed EXIF → empty entries; the manifest was already verified.
    parsed = {};
  }

  const entries: DerivedEntry[] = [];
  for (const [key, raw] of Object.entries(parsed)) {
    if (GPS_SCRUB.test(key)) continue;
    // exifr returns UserComment as a string or Uint8Array, keeping its 8-byte
    // charset prefix (NULs trip CONTROL_BYTES) — normalise + strip. UNICODE/JIS
    // payloads aren't decoded; no current source writes them.
    let rawValue: unknown = raw;
    if (key === "userComment") {
      const s = raw instanceof Uint8Array ? Buffer.from(raw).toString("latin1") : raw;
      if (typeof s === "string") rawValue = stripExifCommentPrefix(s);
    }
    let value = formatExifValue(rawValue);
    if (value === null) continue;
    // Focal length carries a unit (matches the old client extractor's "4.5 mm").
    if (key === "FocalLength" || key === "FocalLengthIn35mmFormat") value = `${value} mm`;
    entries.push({ label: key, value });
  }

  // Privacy-backstop probe (location-privacy.ts). Presence only, kept SEPARATE
  // from the gps:false display parse above so that invariant stays intact.
  // Require BOTH coords — matching coordPair's both-or-neither on the assertion
  // side — so a half-pair EXIF can't read as present here while the assertion
  // reads as absent (that mismatch would false-reject). Unparsable → absent.
  let bytesHadGps = false;
  try {
    const g = (await exifr.gps(assetBytes).catch(() => null)) as
      | { latitude?: number; longitude?: number }
      | null;
    bytesHadGps = !!g && Number.isFinite(g.latitude) && Number.isFinite(g.longitude);
  } catch {
    bytesHadGps = false;
  }

  const exif =
    assertionData(active, METADATA_ASSERTION_LABEL) ??
    assertionData(active, LEGACY_EXIF_ASSERTION_LABEL);
  return {
    entries,
    bytesHadGps,
    ...coordPair(
      toCoord(exif?.["exif:GPSLatitude"], 90, "NS"),
      toCoord(exif?.["exif:GPSLongitude"], 180, "EW"),
    ),
    location: readLocationLabel(active),
    metadataType: "exif",
  };
}

interface FfprobeStream {
  codec_type?: string;
  codec_name?: string;
  profile?: string;
  width?: number;
  height?: number;
  r_frame_rate?: string;
  bit_rate?: string;
  sample_rate?: string;
  channels?: number;
  color_space?: string;
  color_transfer?: string;
  color_primaries?: string;
  side_data_list?: Array<{ rotation?: number }>;
  tags?: Record<string, string>;
}
interface FfprobeJson {
  streams?: FfprobeStream[];
  format?: { bit_rate?: string; size?: string; tags?: Record<string, string> };
}

/** ffprobe color_primaries/space → the native extractor's Color Standard label. */
function colorStandard(s: FfprobeStream): string | null {
  const v = (s.color_primaries || s.color_space || "").toLowerCase();
  if (!v) return null;
  if (v.includes("2020")) return "BT.2020";
  if (v.includes("709")) return "BT.709";
  if (v.includes("601") || v.includes("170m") || v.includes("470bg") || v.includes("smpte-c") || v.includes("ebu"))
    return "BT.601";
  return `Unknown (${s.color_primaries || s.color_space})`;
}

/** ffprobe color_transfer → the native extractor's Color Transfer label. */
function colorTransfer(s: FfprobeStream): string | null {
  const v = (s.color_transfer || "").toLowerCase();
  if (!v) return null;
  if (v.includes("2084") || v.includes("pq")) return "PQ (HDR10)";
  if (v.includes("b67") || v.includes("hlg")) return "HLG";
  if (v.includes("709") || v.includes("170m") || v.includes("iec61966") || v.includes("601") || v.includes("bt470"))
    return "SDR";
  return `Unknown (${s.color_transfer})`;
}

/** "30/1" → 30.00; null when unparseable or zero-denominator. */
function frameRate(r: string | undefined): number | null {
  if (!r) return null;
  const m = r.match(/^(\d+)\/(\d+)$/);
  if (!m) return null;
  const num = Number(m[1]);
  const den = Number(m[2]);
  if (!den) return null;
  return num / den;
}

/** Container location atom present? (ffprobe surfaces the moov-box location as
 *  a `location`-keyed tag.) Presence only, for the privacy backstop; reuses
 *  GPS_SCRUB and requires a non-empty value so an empty tag isn't a false leak. */
function hasLocationTag(probe: FfprobeJson): boolean {
  const scan = (tags?: Record<string, string>) =>
    !!tags &&
    Object.entries(tags).some(
      ([k, v]) => GPS_SCRUB.test(k) && typeof v === "string" && v.trim() !== "",
    );
  if (scan(probe.format?.tags)) return true;
  return (probe.streams ?? []).some((s) => scan(s.tags));
}

/**
 * Video: probe the validated MP4 bytes with ffprobe (the technical fields live
 * only in the hash-bound moov boxes, not the manifest), map to the native
 * extractor's entry labels, take lat/lon from the signed stds.iptc
 * LocationCreated and the location label from org.realreel.upload.
 *
 * Entries are an explicit allowlist — we never dump ffprobe's full field set
 * (that would surface the container `location` atom and other noise). GPS is
 * read from the assertion only; the container location is never touched.
 */
async function deriveVideoMetadata(
  assetBytes: Buffer,
  active: ManifestShape | undefined,
): Promise<DerivedMetadata> {
  const entries: DerivedEntry[] = [];
  const tmpPath = join(tmpdir(), `rr-verify-${randomUUID()}.mp4`);
  let probe: FfprobeJson | null = null;
  try {
    await writeFile(tmpPath, assetBytes);
    const { stdout } = await execFileAsync(
      "ffprobe",
      // One local file, read as the MP4 it must be: never a playlist or any
      // other format that names more files or addresses to open.
      [
        ...["-v", "quiet", "-protocol_whitelist", "file", "-f", "mov"],
        ...["-print_format", "json", "-show_format", "-show_streams", tmpPath],
      ],
      // timeout: the asset is attacker-influenced (only hash-bound, not
      // moov-shape-constrained); a crafted MP4 that hangs ffprobe must not pin
      // a worker. On timeout execFile rejects → the catch leaves it unprobed.
      { maxBuffer: 8 * 1024 * 1024, timeout: 10_000, killSignal: "SIGKILL" },
    );
    probe = JSON.parse(stdout) as FfprobeJson;
  } catch {
    // Non-probeable input or no ffprobe → empty technical tail, and the
    // location-privacy backstop is told the bytes weren't checked.
  } finally {
    await unlink(tmpPath).catch(() => {});
  }

  const streams = probe?.streams ?? [];
  const video = streams.find((s) => s.codec_type === "video");
  const audio = streams.find((s) => s.codec_type === "audio");
  const fmt = probe?.format ?? {};
  // ffprobe exits 0 on some cut-off files: without a video stream, nothing was read.
  const bytesHadGps = probe && hasLocationTag(probe) ? true : video ? false : null;

  if (video) {
    // Resolution, rotation-corrected to display dimensions (a 90/270 rotation
    // swaps width/height) — matches the native extractor.
    const rot = video.side_data_list?.find((d) => typeof d.rotation === "number")?.rotation ?? 0;
    const swap = Math.abs(rot) % 180 === 90;
    const w = video.width;
    const h = video.height;
    if (typeof w === "number" && typeof h === "number") {
      entries.push({ label: "Resolution", value: swap ? `${h} × ${w}` : `${w} × ${h}` });
    }
    if (rot) entries.push({ label: "Rotation", value: `${((Math.round(rot) % 360) + 360) % 360}°` });

    const fps = frameRate(video.r_frame_rate);
    if (fps != null) entries.push({ label: "Frame Rate", value: `${fps.toFixed(2)} fps` });

    // Stream bitrate, falling back to the container's (video+audio+overhead)
    // when the stream omits it — matches the native extractor.
    const vbr = Number(video.bit_rate ?? fmt.bit_rate);
    if (Number.isFinite(vbr) && vbr > 0)
      entries.push({ label: "Video Bitrate", value: `${(vbr / 1_000_000).toFixed(2)} Mbps` });

    if (video.codec_name) entries.push({ label: "Video Codec", value: video.codec_name });
    if (video.profile) entries.push({ label: "Video Codec Profile", value: video.profile });

    const cs = colorStandard(video);
    if (cs) entries.push({ label: "Color Standard", value: cs });
    const ct = colorTransfer(video);
    if (ct) entries.push({ label: "Color Transfer", value: ct });
  }

  if (audio) {
    if (audio.codec_name) entries.push({ label: "Audio Codec", value: audio.codec_name });
    if (audio.profile) entries.push({ label: "Audio Codec Profile", value: audio.profile });
    if (audio.sample_rate) entries.push({ label: "Audio Sample Rate", value: `${audio.sample_rate} Hz` });
    if (typeof audio.channels === "number")
      entries.push({ label: "Audio Channels", value: String(audio.channels) });
  }

  // "Creation Time (MP4)" — mirrors the native Android label. ffprobe normalizes
  // the container timestamp to UTC ("2026-05-21T23:50:12.000000Z"); we strip the
  // fractional seconds + zone to a clean "YYYY-MM-DD HH:MM:SS". Note this is UTC
  // wall-clock, not the capture device's local zone (unknowable server-side).
  const creation = fmt.tags?.["creation_time"];
  if (creation) {
    const m = creation.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})/);
    // Non-ISO fallback routed through formatExifValue for the same guard.
    const value = m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}:${m[6]}` : formatExifValue(creation);
    if (value !== null) entries.push({ label: "Creation Time (MP4)", value });
  }

  const size = Number(fmt.size);
  if (Number.isFinite(size) && size > 0) {
    const mb = size / (1024 * 1024);
    entries.push({ label: "File size", value: `${mb.toFixed(1)} MB` });
  }

  // The RealReel capture breadcrumb ({realreel:{version,platform}}) drives the
  // "with RealReel" subline + video source line in the display. Kept verbatim
  // (the display pretty-prints + reads its namespace).
  const comment = fmt.tags?.["com.realreel.comment"];
  if (comment) {
    const value = formatExifValue(comment);
    if (value !== null) entries.push({ label: "com.realreel.comment", value });
  }

  const iptc =
    assertionData(active, METADATA_ASSERTION_LABEL) ??
    assertionData(active, LEGACY_IPTC_ASSERTION_LABEL);
  const created = iptc?.["Iptc4xmpExt:LocationCreated"];
  const loc =
    Array.isArray(created) && created[0] && typeof created[0] === "object"
      ? (created[0] as Record<string, unknown>)
      : undefined;

  return {
    // GPS_SCRUB filter for parity with the photo path: the labels above are all
    // hardcoded (so a no-op today), but it keeps the scrub a universal backstop
    // if a future field ever sources a label from the probe.
    entries: entries.filter((e) => !GPS_SCRUB.test(e.label)),
    bytesHadGps,
    ...coordPair(
      toCoord(loc?.["exif:GPSLatitude"], 90, "NS"),
      toCoord(loc?.["exif:GPSLongitude"], 180, "EW"),
    ),
    location: readLocationLabel(active),
    metadataType: "video",
  };
}

/** Photo vs video from the verified BYTES (shared container sniff), not the
 *  client mimeType — the metadataType we store must be bound to the upload,
 *  like every other displayed value. Falls back to the mimeType hint when
 *  inconclusive. */
function isVideoUpload(bytes: Buffer, mimeType: string): boolean {
  const kind = sniffContainer(bytes);
  if (kind === "isobmff") return true;
  if (kind === "jpeg") return false;
  return mimeType.toLowerCase().startsWith("video/");
}

/**
 * Derive displayed metadata from a verified upload. `active` is the Stage-2
 * (RealReel-signed) active manifest — the uniform derivation source (it carries
 * c2pa.metadata — legacy stds.exif / stds.iptc for pre-cutover app builds —
 * even for a wrapped Pixel parent).
 */
export async function deriveMetadata(args: {
  assetBytes: Buffer;
  mimeType: string;
  active: ManifestShape | undefined;
}): Promise<DerivedMetadata> {
  return isVideoUpload(args.assetBytes, args.mimeType)
    ? deriveVideoMetadata(args.assetBytes, args.active)
    : derivePhotoMetadata(args.assetBytes, args.active);
}
