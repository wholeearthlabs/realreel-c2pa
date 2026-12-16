// Throwaway signing material, a real RFC 3161 authority on localhost, and
// captures signed under them, so the tests sign and timestamp with no network.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type RequestListener, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  Builder,
  CallbackSigner,
  Context,
  Reader,
  type DestinationBufferAsset,
} from "@contentauth/c2pa-node";
import type { ManifestStoreShape } from "@realreel/c2pa-trust-core";
import { C2PA_SIGNING_EKU_CONFIG, loadTrustConfig } from "@realreel/verifier/original";
import { verify, type VerifyResult } from "@realreel/verifier/verify";
import piexif from "piexifjs";
import sharp from "sharp";
import { expect } from "vitest";
import type { Config } from "../src/config.js";
import type { SignerDeps } from "../src/signer.js";
import { loadPemSigningKey, type SigningKey } from "../src/signing-key.js";

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export const CHALLENGE = "c2luZ2xlLXVzZS1jaGFsbGVuZ2U=";

export const testConfig: Config = {
  port: 0,
  isProduction: false,
  sharedSecret: "test-secret",
  assetStorageHostAllowlist: new Set(),
  maxOriginalBytes: 10 * 1024 * 1024,
  trustSourcesPath: "",
  networkRevocation: false,
  signingCertChainPath: "",
  signingKeyPath: "",
  geocodingApiKey: undefined,
  sentryDsn: undefined,
};

/** A Pixel photo with an HDR gain map and GPS. */
export const pixelOriginal = () =>
  readFileSync(here("../../verifier/__tests__/fixtures/pixel-og.jpg"));

const certs = mkdtempSync(join(tmpdir(), "web-signer-certs-"));
execFileSync(here("../scripts/make-test-certs.sh"), [certs]);
const signingKey = (prefix: string) =>
  loadPemSigningKey(join(certs, `${prefix}chain.pem`), join(certs, `${prefix}key.pem`));
const deviceKey = await signingKey("device-");

/** What the service runs with, its own test root trusted beside the real ones. */
export async function testDeps(timestampAuthorities: SignerDeps["timestampAuthorities"]): Promise<SignerDeps> {
  const trustConfig = await loadTrustConfig(here("../../verifier/trust-sources.yaml"));
  const root = readFileSync(join(certs, "root.pem"), "utf8");
  return {
    trustConfig: {
      ...trustConfig,
      trustAnchorsBundle: `${trustConfig.trustAnchorsBundle}\n${root}`,
    },
    networkRevocation: false,
    key: await signingKey(""),
    geocodingApiKey: undefined,
    version: "0.0.0",
    timestampAuthorities,
  };
}

export async function serve(handler: RequestListener): Promise<{ server: Server; url: string }> {
  const server = createServer(handler);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return { server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

/** A timestamp authority under the test root. */
export function startTsa(): Promise<{ server: Server; url: string }> {
  const file = (name: string) => join(certs, name);
  writeFileSync(
    file("tsa.cnf"),
    `[tsa]
default_tsa = config
[config]
serial = ${file("tsa-serial")}
signer_digest = sha256
default_policy = 1.2.3.4
digests = sha256, sha384, sha512
ess_cert_id_alg = sha256
`,
  );
  return serve((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      writeFileSync(file("query.tsq"), Buffer.concat(chunks));
      execFileSync(
        "openssl",
        ["ts", "-reply", "-config", file("tsa.cnf"), "-queryfile", file("query.tsq")]
          .concat("-signer", file("tsa.pem"), "-inkey", file("tsa-key.pem"))
          .concat("-chain", file("ica.pem"), "-out", file("reply.tsr")),
        { stdio: "pipe" },
      );
      res.setHeader("content-type", "application/timestamp-reply");
      res.end(readFileSync(file("reply.tsr")));
    });
  });
}

// A public landmark.
const LANDMARK = { latitude: 40.6892, longitude: -74.0445 };

/** Signs as an enrolled device unless given another key. */
async function sign(
  manifest: object,
  intent: Parameters<Builder["setIntent"]>[0],
  input: Buffer,
  builderSettings: object,
  { tsaUrl, key = deviceKey }: { tsaUrl?: string; key?: SigningKey } = {},
): Promise<Buffer> {
  const settings = {
    trust: { trustConfig: C2PA_SIGNING_EKU_CONFIG },
    verify: { verifyTrust: false, verifyAfterSign: false },
    builder: { actions: { allActionsIncluded: true }, ...builderSettings },
  };
  const builder = await Builder.withJsonAsync(
    { claim_generator_info: [{ name: "RealReel", version: "0.0.0" }], ...manifest } as never,
    new Context(settings as never),
  );
  builder.setIntent(intent);
  const signer = CallbackSigner.newSigner(
    { alg: "es256", certs: [key.chainPem], reserveSize: 25_000, tsaUrl, directCoseHandling: false },
    (data) => key.sign(data),
  );
  const output: DestinationBufferAsset = { buffer: null };
  await builder.signAsync(signer, { buffer: input, mimeType: "image/jpeg" }, output);
  return output.buffer!;
}

/** Four flat quadrants: red, green / blue, white, reading left to right. */
export function quadrants(width: number, height: number): Promise<Buffer> {
  const [w, h] = [width / 2, height / 2];
  const block = (background: string, left: number, top: number) => ({
    input: { create: { width: w, height: h, channels: 3 as const, background } },
    left,
    top,
  });
  return sharp({ create: { width, height, channels: 3, background: "white" } })
    .composite([block("red", 0, 0), block("lime", w, 0), block("blue", 0, h)])
    .jpeg({ quality: 95 })
    .toBuffer();
}

/** An in-app RealReel capture with GPS in its EXIF and its signed metadata. */
export async function makeCapture({
  gps = true,
  extraAssertions = [],
  key,
}: { gps?: boolean; extraAssertions?: object[]; key?: SigningKey } = {}): Promise<Buffer> {
  const { GPSHelper, GPSIFD, ImageIFD, ExifIFD } = piexif;
  const exif = piexif.dump({
    "0th": { [ImageIFD.Make]: "Google", [ImageIFD.Model]: "Pixel 10", [ImageIFD.Orientation]: 1 },
    Exif: { [ExifIFD.FNumber]: [17, 10] },
    GPS: gps
      ? {
          [GPSIFD.GPSLatitudeRef]: "N",
          [GPSIFD.GPSLatitude]: GPSHelper.degToDmsRational(LANDMARK.latitude),
          [GPSIFD.GPSLongitudeRef]: "W",
          [GPSIFD.GPSLongitude]: GPSHelper.degToDmsRational(-LANDMARK.longitude),
        }
      : {},
  });
  const jpeg = piexif.insert(exif, (await quadrants(1600, 1200)).toString("latin1"));
  return sign(
    {
      format: "image/jpeg",
      assertions: [
        {
          label: "c2pa.metadata",
          data: {
            "@context": { exif: "http://ns.adobe.com/exif/1.0/" },
            "exif:FNumber": 1.7,
            ...(gps
              ? { "exif:GPSLatitude": "40,41.3520N", "exif:GPSLongitude": "74,2.6700W" }
              : {}),
          },
        },
        { label: "org.realreel.capture", data: { capturerUuid: "test" } },
        ...extraAssertions,
      ],
    },
    { create: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture" },
    Buffer.from(jpeg, "latin1"),
    { thumbnail: { enabled: true } },
    { key },
  );
}

/** The same capture after the app timestamps it later: an Update Manifest on top. */
export function drain(capture: Buffer, tsaUrl: string): Promise<Buffer> {
  return sign(
    { format: "image/jpeg" },
    "update",
    capture,
    {
      thumbnail: { enabled: false },
      autoTimestampAssertion: { enabled: true, skipExisting: false, fetchScope: "parent" },
    },
    { tsaUrl },
  );
}

export async function readStore(jpeg: Buffer): Promise<ManifestStoreShape> {
  const reader = await Reader.fromAsset({ buffer: jpeg, mimeType: "image/jpeg" });
  return reader!.json() as unknown as ManifestStoreShape;
}

/** The verifier's full verdict on an upload, with its database lookups stubbed.
 * An accepted upload must have used up its own challenge, for the user posting. */
export async function verifyUpload(
  jpeg: Buffer,
  declaredLocation: "none" | "general" | "precise",
  { trustConfig }: SignerDeps,
): Promise<VerifyResult> {
  const day = 24 * 60 * 60 * 1000;
  const row = {
    key_id: "web",
    user_id: null,
    platform: "web",
    revoked_at: null,
    public_key: null,
    issued_at: new Date(Date.now() - day),
    expires_at: new Date(Date.now() + day),
  };
  const burned: string[][] = [];
  const burnWebUpload = async (...args: string[]) => void burned.push(args);
  const result = await verify({
    assetBytes: jpeg,
    mimeType: "image/jpeg",
    expectedUserId: "user",
    declaredLocation,
    trustConfig,
    datastore: { lookup: async () => row, burnWebUpload } as never,
  });
  expect(burned).toEqual([[CHALLENGE, "user"]]);
  return result;
}
