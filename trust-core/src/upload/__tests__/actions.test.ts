import { describe, expect, it } from "vitest";

import { orientationAction, stage2DigitalSourceType } from "../actions.js";

const DST = "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture";

describe("orientationAction", () => {
  it("declares nothing when the user neither rotated nor mirrored", () => {
    expect(orientationAction(0, false, DST)).toBeNull();
  });

  it("declares a mirror on its own", () => {
    expect(orientationAction(0, true, DST)).toEqual({
      action: "c2pa.orientation",
      digitalSourceType: DST,
      description: "Mirrored horizontally",
      parameters: { "org.realreel.flip": "horizontal" },
    });
  });

  it("declares a rotation on its own", () => {
    expect(orientationAction(90, false, DST)).toEqual({
      action: "c2pa.orientation",
      digitalSourceType: DST,
      description: "Rotated 90° clockwise",
      parameters: { "org.realreel.angle": 90 },
    });
  });

  it("puts a rotation and a mirror on ONE action, rotation first", () => {
    // Two actions couldn't say which came first (spec 2.4 §18.15.1), and for
    // a quarter turn the order changes the image.
    expect(orientationAction(270, true, DST)).toEqual({
      action: "c2pa.orientation",
      digitalSourceType: DST,
      description: "Rotated 270° clockwise, then mirrored horizontally",
      parameters: { "org.realreel.angle": 270, "org.realreel.flip": "horizontal" },
    });
  });
});

describe("stage2DigitalSourceType", () => {
  it("keeps the capture's own term, spelled canonically", () => {
    expect(stage2DigitalSourceType("https://cv.iptc.org/newscodes/digitalsourcetype/computationalCapture")).toBe(
      "http://cv.iptc.org/newscodes/digitalsourcetype/computationalCapture",
    );
  });

  it("falls back to digitalCapture for a missing or out-of-vocabulary value", () => {
    expect(stage2DigitalSourceType(null)).toBe(DST);
    expect(stage2DigitalSourceType("http://example.com/digitalsourcetype/digitalCapture")).toBe(DST);
  });
});
