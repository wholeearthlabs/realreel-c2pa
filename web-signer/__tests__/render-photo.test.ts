// Every EXIF orientation with every edit, against a reference that applies one
// step at a time. The gain map is checked separately: sharp transforms it on its
// own path, and a wrong one shows only on an HDR screen.

import piexif from "piexifjs";
import sharp from "sharp";
import { expect, it } from "vitest";
import { displayDimensions, renderPhoto, type PhotoEdits } from "../src/photo.js";
import { pixelOriginal } from "./support.js";

type Step = "mirror" | "flip" | 90 | 180 | 270;
const ORIENTATION_STEPS: Record<number, Step[]> = {
  1: [],
  2: ["mirror"],
  3: [180],
  4: ["flip"],
  5: ["mirror", 270],
  6: [90],
  7: ["mirror", 90],
  8: [270],
};

async function apply(image: Buffer, steps: Step[]): Promise<Buffer> {
  for (const step of steps) {
    const one = sharp(image);
    if (step === "mirror") one.flop();
    else if (step === "flip") one.flip();
    else one.rotate(step);
    image = await one.png().toBuffer();
  }
  return image;
}

const thumbnail = (image: Buffer) =>
  sharp(image).removeAlpha().greyscale().resize(48, 48, { fit: "fill" }).raw().toBuffer();

async function difference(a: Buffer, b: Buffer): Promise<number> {
  const [x, y] = [await thumbnail(a), await thumbnail(b)];
  return x.reduce((sum, value, i) => sum + Math.abs(value - y[i]!), 0) / x.length;
}

const gainMap = async (jpeg: Buffer): Promise<Buffer> => {
  const { gainMap } = (await sharp(jpeg).metadata()) as { gainMap?: { image: Buffer } };
  expect(gainMap).toBeDefined();
  return gainMap!.image;
};

it("turns the picture and its HDR gain map the same way", async () => {
  const upright = await renderPhoto(pixelOriginal(), { rotation: 0, mirrored: false });
  const binary = upright.data.toString("latin1");
  const picture = await sharp(upright.data).resize(270).png().toBuffer();
  const map = await sharp(await gainMap(upright.data)).png().toBuffer();

  for (const [orientation, steps] of Object.entries(ORIENTATION_STEPS)) {
    const exif = piexif.dump({ "0th": { [piexif.ImageIFD.Orientation]: Number(orientation) } });
    const input = Buffer.from(piexif.insert(exif, binary), "latin1");
    for (const rotation of [0, 90, 180, 270] as const) {
      for (const mirrored of [false, true]) {
        const edits: PhotoEdits = { rotation, mirrored };
        const expected = [...steps, ...(rotation ? [rotation] : []), ...(mirrored ? ["mirror" as const] : [])];
        const label = `orientation ${orientation}, ${JSON.stringify(edits)}`;
        const { data, width, height } = await renderPhoto(input, edits);
        const reference = await apply(picture, expected);
        const size = await sharp(reference).metadata();
        expect(width, label).toBe(1080);
        expect(height / width, label).toBeCloseTo(size.height / size.width, 2);
        expect(await difference(data, reference), label).toBeLessThan(3);
        expect(await difference(await gainMap(data), await apply(map, expected)), label).toBeLessThan(3);
      }
    }
  }
});

it("refuses an image it can't decode or that is too large", async () => {
  const create = { width: 12_000, height: 9_000, channels: 3 as const, background: "red" };
  const tooLarge = await sharp({ create }).jpeg().toBuffer();
  const truncated = pixelOriginal().subarray(0, 100_000);
  const refusal = { code: "UNSUPPORTED_MEDIA", status: 422 };
  await expect(displayDimensions(tooLarge)).rejects.toMatchObject(refusal);
  await expect(renderPhoto(truncated, { rotation: 0, mirrored: false })).rejects.toMatchObject(refusal);
});
