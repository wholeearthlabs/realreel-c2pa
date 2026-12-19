import type { Server } from "node:http";
import type { ManifestShape } from "@realreel/c2pa-trust-core";
import { pemBundle } from "@realreel/verifier/original";
import sharp from "sharp";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { signManifest } from "../src/sign-manifest.js";
import { checkPhoto, signPhoto, type SignerDeps, type SignPhotoRequest } from "../src/signer.js";
import {
  CHALLENGE,
  drain,
  makeCapture,
  pixelOriginal,
  readStore,
  recordedTrust,
  serve,
  startTsa,
  testDeps,
  verifyUpload,
} from "./support.js";

let tsa: { server: Server; url: string };
let deps: SignerDeps;
let capture: Buffer;

beforeAll(async () => {
  tsa = await startTsa();
  deps = await testDeps([tsa.url]);
  capture = await makeCapture();
});
afterAll(() => tsa.server.close());

const request = (bytes: Buffer, changes: Partial<SignPhotoRequest> = {}): SignPhotoRequest => ({
  original: { bytes, title: "original.jpg" },
  outputTitle: "upload.jpg",
  edits: { rotation: 0, mirrored: false },
  location: "none",
  challenge: CHALLENGE,
  ...changes,
});

async function readUpload(jpeg: Buffer) {
  const store = await readStore(jpeg);
  return { store, upload: store.manifests![store.active_manifest!]! };
}
const assertion = (manifest: ManifestShape, label: string) =>
  manifest.assertions?.find((a) => a.label === label)?.data as Record<string, any> | undefined;
const actions = (manifest: ManifestShape): Record<string, any>[] =>
  assertion(manifest, "c2pa.actions.v2")!.actions;

describe("signPhoto", () => {
  it("signs an in-app capture the verifier accepts, with its location removed", async () => {
    const signed = await signPhoto(request(capture), deps);
    expect(signed).toMatchObject({ width: 1080, height: 810, locationLabel: null });
    const { derived } = await verifyUpload(signed.jpeg, "none", deps);
    expect(JSON.stringify(derived)).not.toContain("GPS");

    const { store, upload } = await readUpload(signed.jpeg);
    const parent = upload.ingredients![0]!.active_manifest!;
    const redacted = `self#jumbf=/c2pa/${parent}/c2pa.assertions/c2pa.metadata`;
    expect(actions(upload).slice(1)).toEqual([
      {
        action: "c2pa.resized.proportional",
        parameters: { "org.realreel.width": 1080, "org.realreel.height": 810 },
      },
      {
        action: "c2pa.transcoded",
        parameters: { "org.realreel.quality": 0.8, "org.realreel.format": "image/jpeg" },
      },
      {
        action: "c2pa.edited.metadata",
        parameters: {
          "org.realreel.removed": [
            "exif:GPSLatitude",
            "exif:GPSLatitudeRef",
            "exif:GPSLongitude",
            "exif:GPSLongitudeRef",
          ],
        },
      },
      {
        action: "c2pa.redacted",
        reason: "c2pa.PII.present",
        description: "GPS",
        parameters: { redacted },
      },
    ]);
    expect(assertion(store.manifests![parent]!, "c2pa.metadata")).toBeUndefined();
    expect(assertion(upload, "org.realreel.web_upload")).toEqual({ challenge: CHALLENGE });
    expect(upload.signature_info).toMatchObject({ common_name: "RealReel Web" });
    expect(upload.signature_info!.time).toBeTruthy();
  });

  it("keeps the location of a precise post and declares the user's edits", async () => {
    const signed = await signPhoto(
      request(capture, { location: "precise", edits: { rotation: 90, mirrored: true } }),
      deps,
    );
    expect(signed).toMatchObject({ width: 1080, height: 1440 });
    await verifyUpload(signed.jpeg, "precise", deps);

    const { upload } = await readUpload(signed.jpeg);
    expect(actions(upload).map((a) => a.action)).toEqual([
      "c2pa.opened",
      "c2pa.orientation",
      "c2pa.resized.proportional",
      "c2pa.transcoded",
    ]);
    expect(actions(upload)[1]).toMatchObject({
      digitalSourceType: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture",
      parameters: { "org.realreel.angle": 90, "org.realreel.flip": "horizontal" },
    });
    expect(assertion(upload, "c2pa.metadata")).toMatchObject({
      "tiff:Model": "Pixel 10",
      "tiff:ImageWidth": 1080,
      "tiff:ImageLength": 1440,
      "exif:FNumber": 1.7,
      "exif:GPSLatitude": "40,41.3520N",
      "exif:GPSLongitude": "74,2.6700W",
    });
  });

  it("is refused by the verifier when it is posted with less location than it carries", async () => {
    const signed = await signPhoto(request(capture, { location: "precise" }), deps);
    await expect(verifyUpload(signed.jpeg, "none", deps)).rejects.toMatchObject({
      code: "LOCATION_PRIVACY_VIOLATION",
    });
  });

  it("redacts the capture itself when an offline capture was timestamped later", async () => {
    const drained = await drain(capture, tsa.url);
    const signed = await signPhoto(request(drained), deps);
    await verifyUpload(signed.jpeg, "none", deps);

    const { store, upload } = await readUpload(signed.jpeg);
    const update = store.manifests![upload.ingredients![0]!.active_manifest!]!;
    const captureLabel = update.ingredients![0]!.active_manifest!;
    expect(actions(upload).at(-1)!.parameters.redacted).toContain(captureLabel);
    expect(assertion(store.manifests![captureLabel]!, "c2pa.metadata")).toBeUndefined();
  });

  it("removes location from every copy of a repeated metadata assertion", async () => {
    const data = {
      "@context": { exif: "http://ns.adobe.com/exif/1.0/" },
      "exif:GPSLatitude": "40,41.3520N",
      "exif:GPSLongitude": "74,2.6700W",
    };
    const extraAssertions = [{ label: "c2pa.metadata", data }];
    const repeated = await makeCapture({ extraAssertions });
    const signed = await signPhoto(request(repeated), deps);
    await verifyUpload(signed.jpeg, "none", deps);
    const { store } = await readUpload(signed.jpeg);
    expect(JSON.stringify(store)).not.toContain(data["exif:GPSLatitude"]);
  });

  it("refuses a file whose bytes changed, before or after a later timestamp", async () => {
    for (const file of [capture, await drain(capture, tsa.url)]) {
      const altered = Buffer.from(file);
      altered[altered.length - 1000]! ^= 0xff;
      await expect(signPhoto(request(altered), deps)).rejects.toMatchObject({ code: "EDITED" });
    }
  });

  it("refuses a trusted name on a certificate no trust root covers", async () => {
    const { trustConfig } = deps;
    const withoutTestRoot = {
      signerAnchorsPem: pemBundle(trustConfig.sources),
      tsaAnchorsPem: pemBundle(trustConfig.tsaRoots),
    };
    const strict = { ...deps, trustConfig: { ...trustConfig, ...withoutTestRoot } };
    expect(await checkPhoto(capture, strict.trustConfig)).toMatchObject({
      ok: false,
      reason: "UNTRUSTED_ISSUER",
    });
    await expect(signPhoto(request(capture), strict)).rejects.toMatchObject({
      code: "UNTRUSTED_ISSUER",
    });
  });

  it("refuses a capture signed with its own certificate", async () => {
    const selfMade = await makeCapture({ key: deps.key });
    await expect(signPhoto(request(selfMade), deps)).rejects.toMatchObject({
      code: "ISSUER_NOT_TRUSTED",
    });
  });

  it("refuses to sign without the location the person chose", async () => {
    const bare = await makeCapture({ gps: false });
    await expect(signPhoto(request(bare, { location: "general" }), deps)).rejects.toMatchObject({
      code: "LOCATION_UNREADABLE",
    });
  });
});

describe("timestamps", () => {
  it("are recorded as trusted with the capture they cover", async () => {
    const { jpeg } = await signPhoto(request(pixelOriginal()), deps);
    expect(await recordedTrust(jpeg)).toEqual(["signingCredential.trusted", "timeStamp.trusted"]);
  });

  // The verifier refuses an upload whose record disagrees with it about a
  // capture under an Update Manifest.
  it("are recorded as trusted whenever the verifier trusts them", async () => {
    const { jpeg } = await signPhoto(request(await drain(capture, tsa.url)), deps);
    expect(await recordedTrust(jpeg)).toEqual(["signingCredential.trusted", "timeStamp.trusted"]);
  });

  it("cover the capture too when it has none of its own", async () => {
    const stamped = async (original: Buffer) => {
      const { jpeg } = await signPhoto(request(original), deps);
      const { upload } = await readUpload(jpeg);
      const stamps = Object.keys(assertion(upload, "c2pa.time-stamp") ?? {});
      return stamps.map((label) => label === upload.ingredients![0]!.active_manifest);
    };
    expect(await stamped(capture)).toEqual([true]);
    expect(await stamped(await makeCapture({ tsaUrl: tsa.url }))).toEqual([]);
    expect(await stamped(await drain(capture, tsa.url))).toEqual([]);
    expect(await stamped(pixelOriginal())).toEqual([]);
  });

  it("are required of the capture", async () => {
    const plain = { buffer: await sharp(capture).jpeg().toBuffer(), mimeType: "image/jpeg" as const };
    const upload = {
      manifest: { claim_generator_info: [{ name: "RealReel", version: "0.0.0" }] },
      original: { asset: plain, title: "original.jpg" },
      output: plain,
      trustConfig: deps.trustConfig,
      key: deps.key,
    };
    await signManifest({ ...upload, timestampOriginal: false }, [tsa.url]);
    await expect(signManifest({ ...upload, timestampOriginal: true }, [tsa.url])).rejects.toThrow(
      /left without a timestamp/,
    );
  });

  it("falls back to the next authority, and never signs without one", async () => {
    let asked = 0;
    const down = await serve((_req, res) => {
      asked += 1;
      res.writeHead(503).end();
    });
    try {
      const withFallback = { ...deps, timestampAuthorities: [down.url, tsa.url] };
      const { jpeg } = await signPhoto(request(capture), withFallback);
      expect((await readUpload(jpeg)).upload.signature_info!.time).toBeTruthy();
      expect(asked).toBe(1);

      const allDown = { ...deps, timestampAuthorities: [down.url, down.url] };
      await expect(signPhoto(request(capture), allDown)).rejects.toThrow(/every timestamp authority/);
      expect(asked).toBe(3);
    } finally {
      down.server.close();
    }
  });
});

describe("checkPhoto", () => {
  it("refuses an upload as an original", async () => {
    const { jpeg } = await signPhoto(request(capture), deps);
    expect(await checkPhoto(jpeg, deps.trustConfig)).toMatchObject({ ok: false, reason: "EDITED" });
  });

  it("reports the displayed size and whether there is GPS", async () => {
    expect(await checkPhoto(pixelOriginal(), deps.trustConfig)).toEqual({
      ok: true,
      hasGps: true,
      width: 3000,
      height: 4000,
    });
  });

  it("refuses a photo with no credentials", async () => {
    const plain = await sharp({ create: { width: 8, height: 8, channels: 3, background: "red" } })
      .jpeg()
      .toBuffer();
    expect(await checkPhoto(plain, deps.trustConfig)).toMatchObject({
      ok: false,
      reason: "NO_C2PA_MANIFEST",
    });
  });
});
