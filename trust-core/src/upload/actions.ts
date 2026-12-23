// The upload actions whose content depends on the capture or the user's edits.

/**
 * The digitalSourceType of an edit the person made: a rotation, mirror or trim.
 * It says how the edit was made, so the capture's own type is never copied
 * here. That stays in the capture's manifest.
 */
export const HUMAN_EDITS = "http://cv.iptc.org/newscodes/digitalsourcetype/humanEdits";

/** A clockwise rotation, then a mirror of the rotated result. At least one is present. */
export type OrientationParameters =
  | { "org.realreel.angle": 90 | 180 | 270; "org.realreel.flip"?: "horizontal" }
  | { "org.realreel.angle"?: never; "org.realreel.flip": "horizontal" };

export interface OrientationAction {
  action: "c2pa.orientation";
  digitalSourceType: typeof HUMAN_EDITS;
  description: string;
  parameters: OrientationParameters;
}

/**
 * The user's rotation and mirror as one action, or null for neither. One
 * action because the spec leaves the actions array unordered (§18.15.1), and a
 * quarter turn then a mirror differs from the reverse.
 */
export function orientationAction(rotation: number, mirrored: boolean): OrientationAction | null {
  if (rotation === 0) {
    if (!mirrored) return null;
    return {
      action: "c2pa.orientation",
      digitalSourceType: HUMAN_EDITS,
      description: "Mirrored horizontally",
      parameters: { "org.realreel.flip": "horizontal" },
    };
  }
  const angle = rotation as 90 | 180 | 270;
  const rotated = `Rotated ${angle}° clockwise`;
  return {
    action: "c2pa.orientation",
    digitalSourceType: HUMAN_EDITS,
    description: mirrored ? `${rotated}, then mirrored horizontally` : rotated,
    parameters: mirrored
      ? { "org.realreel.angle": angle, "org.realreel.flip": "horizontal" }
      : { "org.realreel.angle": angle },
  };
}
