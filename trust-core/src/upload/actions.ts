// The upload actions whose content depends on the capture or the user's edits.

/** The two vocabularies a digitalSourceType may come from (C2PA 2.4 §18.15.4.4). */
export type DigitalSourceTypeUri =
  | `http://cv.iptc.org/newscodes/digitalsourcetype/${string}`
  | `http://c2pa.org/digitalsourcetype/${string}`;

const DIGITAL_CAPTURE: DigitalSourceTypeUri =
  "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture";

/** Either URI scheme: the spec's CDDL comment spells IPTC's with https. */
const DIGITAL_SOURCE_TYPE_TERM_RE =
  /^https?:\/\/(cv\.iptc\.org\/newscodes|c2pa\.org)\/digitalsourcetype\/([A-Za-z]+)$/;

/** The capture's digitalSourceType in canonical spelling, or `digitalCapture`
 * when it declares none from the allowed vocabularies. */
export function stage2DigitalSourceType(parent: string | null): DigitalSourceTypeUri {
  const match = parent?.match(DIGITAL_SOURCE_TYPE_TERM_RE);
  return match
    ? (`http://${match[1]}/digitalsourcetype/${match[2]}` as DigitalSourceTypeUri)
    : DIGITAL_CAPTURE;
}

/** A clockwise rotation, then a mirror of the rotated result. At least one is present. */
export type OrientationParameters =
  | { "org.realreel.angle": 90 | 180 | 270; "org.realreel.flip"?: "horizontal" }
  | { "org.realreel.angle"?: never; "org.realreel.flip": "horizontal" };

export interface OrientationAction {
  action: "c2pa.orientation";
  digitalSourceType: DigitalSourceTypeUri;
  description: string;
  parameters: OrientationParameters;
}

/**
 * The user's rotation and mirror as one action, or null for neither. One
 * action because the spec leaves the actions array unordered (§18.15.1), and a
 * quarter turn then a mirror differs from the reverse.
 */
export function orientationAction(
  rotation: number,
  mirrored: boolean,
  digitalSourceType: DigitalSourceTypeUri,
): OrientationAction | null {
  if (rotation === 0) {
    if (!mirrored) return null;
    return {
      action: "c2pa.orientation",
      digitalSourceType,
      description: "Mirrored horizontally",
      parameters: { "org.realreel.flip": "horizontal" },
    };
  }
  const angle = rotation as 90 | 180 | 270;
  const rotated = `Rotated ${angle}° clockwise`;
  return {
    action: "c2pa.orientation",
    digitalSourceType,
    description: mirrored ? `${rotated}, then mirrored horizontally` : rotated,
    parameters: mirrored
      ? { "org.realreel.angle": angle, "org.realreel.flip": "horizontal" }
      : { "org.realreel.angle": angle },
  };
}
