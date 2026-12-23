import { describe, expect, it } from "vitest";

import { orientationAction } from "../actions.js";

const DST = "http://cv.iptc.org/newscodes/digitalsourcetype/humanEdits";

describe("orientationAction", () => {
  it("declares nothing when the user neither rotated nor mirrored", () => {
    expect(orientationAction(0, false)).toBeNull();
  });

  it("declares a mirror on its own", () => {
    expect(orientationAction(0, true)).toEqual({
      action: "c2pa.orientation",
      digitalSourceType: DST,
      description: "Mirrored horizontally",
      parameters: { "org.realreel.flip": "horizontal" },
    });
  });

  it("declares a rotation on its own", () => {
    expect(orientationAction(90, false)).toEqual({
      action: "c2pa.orientation",
      digitalSourceType: DST,
      description: "Rotated 90° clockwise",
      parameters: { "org.realreel.angle": 90 },
    });
  });

  it("puts a rotation and a mirror on ONE action, rotation first", () => {
    // Two actions couldn't say which came first (spec 2.4 §18.15.1), and for
    // a quarter turn the order changes the image.
    expect(orientationAction(270, true)).toEqual({
      action: "c2pa.orientation",
      digitalSourceType: DST,
      description: "Rotated 270° clockwise, then mirrored horizontally",
      parameters: { "org.realreel.angle": 270, "org.realreel.flip": "horizontal" },
    });
  });
});
