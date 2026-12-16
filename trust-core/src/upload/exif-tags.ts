// EXIF tags added after piexifjs 1.0.6's table was written. piexifjs keeps a
// tag only if its table lists it, so without these a re-encode drops tags
// current iPhones and Pixels write. Entries with no `type` only supply a name:
// piexifjs can't represent the EXIF 3.0 UTF-8 type, and the Interop
// RelatedImage* types vary by writer.

/** The shape of piexifjs's `TAGS` table: IFD name, then tag id. */
export type ExifTagTable = Record<string, Record<number, { name: string; type: string }>>;

export type ExifTagType = "Byte" | "Ascii" | "Short" | "Long" | "Rational" | "Undefined" | "SLong" | "SRational";

export const EXIF_TAG_SUPPLEMENT: Readonly<
  Record<"Exif" | "GPS" | "Interop", Readonly<Record<number, { name: string; type?: ExifTagType }>>>
> = {
  Exif: {
    0x9010: { name: "OffsetTime", type: "Ascii" },
    0x9011: { name: "OffsetTimeOriginal", type: "Ascii" },
    0x9012: { name: "OffsetTimeDigitized", type: "Ascii" },
    0x9400: { name: "Temperature", type: "SRational" },
    0x9401: { name: "Humidity", type: "Rational" },
    0x9402: { name: "Pressure", type: "Rational" },
    0x9403: { name: "WaterDepth", type: "SRational" },
    0x9404: { name: "Acceleration", type: "Rational" },
    0x9405: { name: "CameraElevationAngle", type: "SRational" },
    0xa436: { name: "ImageTitle" },
    0xa437: { name: "Photographer" },
    0xa438: { name: "ImageEditor" },
    0xa439: { name: "CameraFirmware" },
    0xa43a: { name: "RAWDevelopingSoftware" },
    0xa43b: { name: "ImageEditingSoftware" },
    0xa43c: { name: "MetadataEditingSoftware" },
    0xa460: { name: "CompositeImage", type: "Short" },
    0xa461: { name: "SourceImageNumberOfCompositeImage", type: "Short" },
    0xa462: { name: "SourceExposureTimesOfCompositeImage", type: "Undefined" },
  },
  GPS: {},
  Interop: {
    0x0002: { name: "InteroperabilityVersion", type: "Undefined" },
    0x1000: { name: "RelatedImageFileFormat" },
    0x1001: { name: "RelatedImageWidth" },
    0x1002: { name: "RelatedImageLength" },
  },
};

/**
 * Add the typed entries to piexifjs's `TAGS` table, in place. Never replaces a
 * tag the table already has.
 */
export function registerExifTags(table: ExifTagTable): void {
  for (const [ifd, tags] of Object.entries(EXIF_TAG_SUPPLEMENT)) {
    const target = (table[ifd] ??= {});
    for (const [id, entry] of Object.entries(tags)) {
      const tag = Number(id);
      if (entry.type && !target[tag]) target[tag] = { name: entry.name, type: entry.type };
    }
  }
}
