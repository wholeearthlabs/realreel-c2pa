// The photo edits the app makes before signing an upload, made here to the same
// rules: the source's EXIF orientation applied, the user's rotation then
// mirror, 1080 px wide, JPEG at 0.8, and the source's EXIF carried over.

import {
  applyLocationOption,
  diffRemovedMetadata,
  extractGpsCoordinates,
  inventoryJpegMetadata,
  registerExifTags,
  type GpsCoordinates,
  type JpegMetadataInventory,
} from "@realreel/c2pa-trust-core/upload";
import type { LocationLevel } from "@realreel/c2pa-trust-core";
import piexif, { type ExifDict } from "piexifjs";
import sharp from "sharp";
import { SignerError } from "./errors.js";

// Missing from sharp's typings. It is experimental there, so the version is
// pinned and the geometry test covers it.
declare module "sharp" {
  interface Sharp {
    keepGainMap(): Sharp;
  }
}

export const OUTPUT_WIDTH = 1080;
export const JPEG_QUALITY = 0.8;
const MAX_INPUT_PIXELS = 100_000_000;

// piexifjs only rewrites tags it knows, and its table stops at EXIF 2.3.
registerExifTags(piexif.TAGS);

export interface PhotoEdits {
  /** Clockwise, applied before the mirror. */
  rotation: 0 | 90 | 180 | 270;
  mirrored: boolean;
}

export interface PhotoMetadata {
  /** Null when the photo has no EXIF at all. */
  exif: ExifDict | null;
  coordinates: GpsCoordinates | null;
  inventory: JpegMetadataInventory;
}

export interface ProcessedPhoto {
  jpeg: Buffer;
  width: number;
  height: number;
  /** The EXIF written into `jpeg`, or null when there was none to carry. */
  exif: ExifDict | null;
  /** What the original carried and `jpeg` does not. */
  removedMetadata: string[];
}

function metadataStep<T>(step: string, run: () => T): T {
  try {
    return run();
  } catch (e) {
    throw new SignerError("METADATA_NOT_PRESERVED", `metadata ${step} failed: ${String(e)}`, 422, {
      cause: e,
    });
  }
}

async function decodable<T>(work: Promise<T>): Promise<T> {
  try {
    return await work;
  } catch (e) {
    throw new SignerError("UNSUPPORTED_MEDIA", `the image can't be decoded: ${String(e)}`, 422, {
      cause: e,
    });
  }
}

/** Width and height as displayed, with the EXIF orientation applied. */
export async function displayDimensions(
  jpeg: Buffer,
): Promise<{ width: number; height: number }> {
  const { autoOrient } = await decodable(
    sharp(jpeg, { limitInputPixels: MAX_INPUT_PIXELS }).metadata(),
  );
  return autoOrient;
}

export function readPhotoMetadata(jpeg: Buffer): PhotoMetadata {
  // piexifjs and the inventory both take a string with one char per byte.
  const binary = jpeg.toString("latin1");
  const exif = metadataStep("read", () => piexif.load(binary));
  // The embedded preview shows the original's pixels, and piexifjs refuses to
  // write one over 64 kB.
  delete exif.thumbnail;
  exif["1st"] = {};
  const hasExif = [exif["0th"], exif.Exif, exif.GPS, exif.Interop].some(
    (ifd) => ifd && Object.keys(ifd).length > 0,
  );
  return {
    exif: hasExif ? exif : null,
    coordinates: extractGpsCoordinates(exif),
    inventory: metadataStep("inventory", () =>
      inventoryJpegMetadata(binary, piexif.TAGS),
    ),
  };
}

// EXIF Orientation as [mirror, then rotate clockwise].
const ORIENTATIONS: Record<number, [boolean, number]> = {
  1: [false, 0],
  2: [true, 0],
  3: [false, 180],
  4: [true, 180],
  5: [true, 270],
  6: [false, 90],
  7: [true, 90],
  8: [false, 270],
};

/** Apply the EXIF orientation and the user's edits, resize and encode. */
export async function renderPhoto(
  jpeg: Buffer,
  { rotation, mirrored }: PhotoEdits,
): Promise<{ data: Buffer; width: number; height: number }> {
  const image = sharp(jpeg, { limitInputPixels: MAX_INPUT_PIXELS });
  const { orientation = 1 } = await decodable(image.metadata());
  // One mirror and one rotation, not autoOrient(): combined with rotate() or
  // flop() that turns the picture correctly but not its HDR gain map. sharp
  // mirrors before it rotates, so a mirror added last reverses the angle.
  let [flop, angle] = ORIENTATIONS[orientation] ?? [false, 0];
  angle += rotation;
  if (mirrored) {
    flop = !flop;
    angle = -angle;
  }
  const { data, info } = await decodable(
    image
      .flop(flop)
      .rotate((angle + 720) % 360)
      .resize({ width: OUTPUT_WIDTH })
      .keepIccProfile()
      .keepGainMap()
      .jpeg({ quality: JPEG_QUALITY * 100 })
      .toBuffer({ resolveWithObject: true }),
  );
  return { data, width: info.width, height: info.height };
}

export async function processPhoto(
  original: Buffer,
  metadata: PhotoMetadata,
  edits: PhotoEdits,
  location: LocationLevel,
): Promise<ProcessedPhoto> {
  const { data, width, height } = await renderPhoto(original, edits);
  const exif = metadata.exif && structuredClone(metadata.exif);
  let binary = data.toString("latin1");
  if (exif) {
    metadataStep("write", () => {
      applyLocationOption(exif, location);
      const { ImageIFD, ExifIFD } = piexif;
      if (exif["0th"]) {
        if (exif["0th"][ImageIFD.Orientation]) exif["0th"][ImageIFD.Orientation] = 1;
        exif["0th"][ImageIFD.ImageWidth] = width;
        exif["0th"][ImageIFD.ImageLength] = height;
      }
      if (exif.Exif) {
        exif.Exif[ExifIFD.PixelXDimension] = width;
        exif.Exif[ExifIFD.PixelYDimension] = height;
      }
      binary = piexif.insert(piexif.dump(exif), binary);
    });
  }
  const removedMetadata = metadataStep("inventory", () =>
    diffRemovedMetadata(metadata.inventory, inventoryJpegMetadata(binary, piexif.TAGS)),
  );
  return { jpeg: Buffer.from(binary, "latin1"), width, height, exif, removedMetadata };
}
