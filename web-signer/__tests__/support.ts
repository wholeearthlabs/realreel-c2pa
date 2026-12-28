// Throwaway signing material, a real RFC 3161 authority on localhost, and
// captures signed under them, so the tests sign and timestamp with no network.

import { execFileSync } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type RequestListener, type Server } from "node:http";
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
import { buildServer as buildTranscoder, loadAssets } from "@realreel/transcoder/server";
import { loadTrustConfig } from "@realreel/verifier/original";
import { verify, type VerifyResult } from "@realreel/verifier/verify";
import piexif from "piexifjs";
import sharp from "sharp";
import { expect } from "vitest";
import { fromFile } from "../src/certificate.js";
import type { Config } from "../src/config.js";
import type { SignerDeps } from "../src/signer.js";
import { pemKey, signingKey, type SigningKey } from "../src/signing-key.js";

const here = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export const CHALLENGE = "c2luZ2xlLXVzZS1jaGFsbGVuZ2U=";

export const testConfig: Config = {
  port: 0,
  isProduction: false,
  role: "both",
  sharedSecret: "test-secret",
  watermark: { secret: "test-watermark-secret", tokenKey: "test-token-key" },
  videoQueue: undefined,
  assetStorageHostAllowlist: new Set(),
  outputBuckets: new Set(["media"]),
  maxPhotoBytes: 10 * 1024 * 1024,
  maxVideoBytes: 10 * 1024 * 1024,
  maxClipSeconds: 60,
  transcoderUrl: "http://127.0.0.1:9",
  trustSourcesPath: "",
  networkRevocation: false,
  signingKey: { path: "" },
  signingCertificate: { path: "" },
  geocodingApiKey: undefined,
  sentryDsn: undefined,
};

/** For work that has no deadline. */
export const noDeadline = new AbortController().signal;

export const fixture = (name: string) =>
  readFileSync(here(`../../verifier/__tests__/fixtures/${name}`));

/** A Pixel photo with an HDR gain map and GPS, whose certificate has expired. */
export const pixelOriginal = () => fixture("pixel-og.jpg");

const certs = mkdtempSync(join(tmpdir(), "web-signer-certs-"));
execFileSync(here("../scripts/make-test-certs.sh"), [certs]);
async function fileKey(prefix: string): Promise<SigningKey> {
  const key = await pemKey(join(certs, `${prefix}key.pem`));
  return signingKey(key, await fromFile(join(certs, `${prefix}chain.pem`), key));
}
const deviceKey = await fileKey("device-");

/** Another certificate for that device, which expires in a few seconds. */
export async function expiringDeviceKey(seconds: number): Promise<{ key: SigningKey; expiresAt: number }> {
  const file = (name: string) => join(certs, name);
  const expiresAt = (Math.floor(Date.now() / 1000) + seconds) * 1000;
  const utc = (ms: number) => `${new Date(ms).toISOString().replace(/\D/g, "").slice(0, 14)}Z`;
  const openssl = (...args: string[]) => execFileSync("openssl", args, { stdio: "pipe" });
  writeFileSync(file("ca-index"), "");
  writeFileSync(
    file("ca.cnf"),
    `[ca]
default_ca = config
[config]
database = ${file("ca-index")}
new_certs_dir = ${certs}
rand_serial = yes
default_md = sha256
policy = policy
[policy]
countryName = supplied
organizationName = supplied
commonName = supplied
`,
  );
  copyFileSync(file("device-key.pem"), file("expiring-key.pem"));
  openssl(
    ...["req", "-new", "-config", file("ext.cnf"), "-key", file("expiring-key.pem")],
    ...["-subj", "/C=US/O=Whole Earth Labs LLC/CN=RealReel Android", "-out", file("expiring.csr")],
  );
  openssl(
    ...["ca", "-batch", "-notext", "-config", file("ca.cnf"), "-in", file("expiring.csr")],
    ...["-cert", file("ica.pem"), "-keyfile", file("ica-key.pem"), "-extfile", file("ext.cnf"), "-extensions", "leaf"],
    ...["-startdate", utc(Date.now() - 60_000), "-enddate", utc(expiresAt), "-out", file("expiring.pem")],
  );
  writeFileSync(file("expiring-chain.pem"), readFileSync(file("expiring.pem"), "utf8") + readFileSync(file("ica.pem"), "utf8"));
  return { key: await fileKey("expiring-"), expiresAt };
}

/** What the service runs with, its own test root trusted beside the real ones. */
export async function testDeps(timestampAuthorities: string[]): Promise<SignerDeps> {
  const trustConfig = await loadTrustConfig(here("../../verifier/trust-sources.yaml"));
  const root = readFileSync(join(certs, "root.pem"), "utf8");
  return {
    trustConfig: {
      ...trustConfig,
      signerAnchorsPem: `${trustConfig.signerAnchorsPem}\n${root}`,
      tsaAnchorsPem: `${trustConfig.tsaAnchorsPem}\n${root}`,
    },
    networkRevocation: false,
    key: await fileKey(""),
    geocodingApiKey: undefined,
    transcoderUrl: testConfig.transcoderUrl,
    maxClipSeconds: testConfig.maxClipSeconds,
    version: "0.0.0",
    timestampAuthorities,
  };
}

export async function serve(
  handler: (...args: Parameters<RequestListener>) => unknown,
): Promise<{ server: Server; url: string }> {
  const server = createServer((req, res) => {
    Promise.resolve(handler(req, res)).catch((e: unknown) => res.writeHead(500).end(String(e)));
  });
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return { server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}` };
}

/** `assets`: the folder of the watermark's font and images. */
export async function startTranscoder(assets?: string): Promise<{ close: () => void; url: string }> {
  const server = buildTranscoder(assets ? await loadAssets(assets) : undefined);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  return { close: () => void server.close(), url: `http://127.0.0.1:${port}` };
}

/** Stand-ins for the watermark's font and images, which aren't in this repository. */
export function watermarkAssets(): string {
  const assets = mkdtempSync(join(tmpdir(), "watermark-assets-"));
  for (const folder of ["font", "logo", "label"]) mkdirSync(join(assets, folder));
  copyFileSync(
    execFileSync("fc-match", ["-f", "%{file}", "sans:bold"]).toString(),
    join(assets, "font/Satoshi-Bold.otf"),
  );
  for (const [name, size] of [["logo/logo-on-dark", "1200x286"], ["label/label-warning", "64x64"]]) {
    execFileSync("ffmpeg", ["-v", "error", "-f", "lavfi", "-i", `color=white:s=${size}`, "-frames:v", "1", join(assets, `${name}.png`)]);
  }
  return assets;
}

/** A timestamp authority under the test root, at a path as SSL.com's is. */
export async function startTsa(): Promise<{ server: Server; url: string }> {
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
  const { server, url } = await serve((req, res) => {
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
  return { server, url: `${url}/tsa` };
}

const readBody = async (req: IncomingMessage): Promise<string> => {
  const chunks: Buffer[] = [];
  for await (const chunk of req) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString();
};

export const ACCESS_TOKEN = "access-token";
export const idTokenFor = (audience: string) => `id-token-for-${audience}`;

/** Google's metadata server, for an account whose tokens are plain strings. */
export function startMetadataServer(): Promise<{ server: Server; url: string }> {
  const base = "/computeMetadata/v1/instance/service-accounts/default/";
  return serve((req, res) => {
    const url = new URL(req.url!, "http://metadata");
    if (req.headers["metadata-flavor"] !== "Google") res.writeHead(403).end();
    else if (url.pathname === `${base}token`) res.end(JSON.stringify({ access_token: ACCESS_TOKEN }));
    else if (url.pathname === `${base}identity`) res.end(idTokenFor(url.searchParams.get("audience")!));
    else res.writeHead(404).end();
  });
}

export const KMS_KEY = "projects/p/locations/l/keyRings/r/cryptoKeys/web-signer/cryptoKeyVersions/1";

/** Cloud KMS with one P-384 key version. Counts its signatures, and can be told
 * to return one from another key. */
export async function startKms() {
  const keyFile = (name: string) => {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-384" });
    writeFileSync(join(certs, name), privateKey.export({ type: "pkcs8", format: "pem" }));
    return { file: join(certs, name), publicPem: publicKey.export({ type: "spki", format: "pem" }) };
  };
  const [key, other] = [keyFile("kms-key.pem"), keyFile("kms-other-key.pem")];
  const state = { signatures: 0, wrongKey: false };
  const { server, url } = await serve(async (req, res) => {
    if (req.headers.authorization !== `Bearer ${ACCESS_TOKEN}`) return void res.writeHead(401).end();
    if (req.method === "GET" && req.url === `/v1/${KMS_KEY}/publicKey`) {
      return void res.end(JSON.stringify({ pem: key.publicPem, algorithm: "EC_SIGN_P384_SHA384" }));
    }
    if (req.method !== "POST" || req.url !== `/v1/${KMS_KEY}:asymmetricSign`) return void res.writeHead(404).end();
    const digest = Buffer.from(JSON.parse(await readBody(req)).digest.sha384, "base64");
    // Signs the digest as given, as KMS does.
    const inkey = state.wrongKey ? other.file : key.file;
    const signature = execFileSync("openssl", ["pkeyutl", "-sign", "-inkey", inkey], { input: digest });
    state.signatures++;
    res.end(JSON.stringify({ signature: signature.toString("base64"), name: KMS_KEY }));
  });
  return { server, url: `${url}/v1`, state };
}

/** The CA issuer's /web-leaf, issuing from the test intermediate. Can be told to
 * fail, or to answer with another chain. */
export async function startCa() {
  const file = (name: string) => join(certs, name);
  const state = {
    requests: [] as { authorization?: string }[],
    days: 180,
    down: false,
    answer: undefined as string | undefined,
  };
  const { server, url } = await serve(async (req, res) => {
    if (req.method !== "POST" || req.url !== "/web-leaf") return void res.writeHead(404).end();
    state.requests.push({ authorization: req.headers.authorization });
    const { csrPem } = JSON.parse(await readBody(req)) as { csrPem: string };
    if (state.down) return void res.writeHead(500).end(JSON.stringify({ error: "Issuance failed" }));
    writeFileSync(file("web-leaf.csr"), csrPem);
    execFileSync("openssl", ["req", "-verify", "-noout", "-in", file("web-leaf.csr")], { stdio: "pipe" });
    execFileSync(
      "openssl",
      ["x509", "-req", "-in", file("web-leaf.csr"), "-CA", file("ica.pem"), "-CAkey", file("ica-key.pem")]
        .concat("-days", String(state.days), "-set_serial", `0x${Date.now().toString(16)}${state.requests.length}`)
        .concat("-extfile", file("ext.cnf"), "-extensions", "leaf", "-out", file("web-leaf.pem")),
      { stdio: "pipe" },
    );
    const leafChainPEM = state.answer ?? readFileSync(file("web-leaf.pem"), "utf8") + readFileSync(file("ica.pem"), "utf8");
    res.end(JSON.stringify({ leafChainPEM }));
  });
  return { server, url, state };
}

/** The chain of the test device, for a key that isn't its own. */
export const deviceChain = () => readFileSync(join(certs, "device-chain.pem"), "utf8");

// A public landmark.
const LANDMARK = { latitude: 40.6892, longitude: -74.0445 };
export const LANDMARK_ISO6709 = "+40.6892-074.0445+010.000/";

/** Signs as an enrolled device unless given another key. */
async function sign(
  manifest: { format: string; assertions?: object[] },
  intent: Parameters<Builder["setIntent"]>[0],
  input: Buffer,
  builderSettings: object,
  { tsaUrl, key = deviceKey }: { tsaUrl?: string; key?: SigningKey } = {},
): Promise<Buffer> {
  const settings = {
    verify: { verifyTrust: false, verifyAfterSign: false },
    builder: { actions: { allActionsIncluded: true }, ...builderSettings },
  };
  const builder = await Builder.withJsonAsync(
    { claim_generator_info: [{ name: "RealReel", version: "0.0.0" }], ...manifest } as never,
    new Context(settings as never),
  );
  builder.setIntent(intent);
  const signer = CallbackSigner.newSigner(
    { alg: "es384", certs: [await key.chain()], reserveSize: 25_000, tsaUrl, directCoseHandling: false },
    (data) => key.sign(data),
  );
  const output: DestinationBufferAsset = { buffer: null };
  await builder.signAsync(signer, { buffer: input, mimeType: manifest.format }, output);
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
  tsaUrl,
}: { gps?: boolean; extraAssertions?: object[]; key?: SigningKey; tsaUrl?: string } = {}): Promise<Buffer> {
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
    { key, tsaUrl },
  );
}

/** Three seconds of an in-app iPhone video: 360x640 as displayed, stored
 * sideways, with the container metadata the app records. */
export async function makeVideoCapture({ gps = true }: { gps?: boolean } = {}): Promise<Buffer> {
  const flat = join(certs, "flat.mov");
  const video = join(certs, "capture.mov");
  const ffmpeg = (...args: string[]) => execFileSync("ffmpeg", ["-v", "error", "-y", ...args]);
  ffmpeg(
    ...["-f", "lavfi", "-i", "testsrc2=s=640x360:r=30", "-f", "lavfi", "-i", "sine", "-t", "3"],
    ...["-pix_fmt", "yuv420p", "-c:a", "aac", flat],
  );
  const tags = {
    "com.apple.quicktime.creationdate": "2026-12-17T08:44:58-0800",
    "com.apple.quicktime.camera.lens_model": "iPhone",
    "com.realreel.comment": '{"realreel":{"version":"0.0.0"}}',
    ...(gps ? { "com.apple.quicktime.location.ISO6709": LANDMARK_ISO6709 } : {}),
  };
  ffmpeg(
    ...["-display_rotation", "-90", "-i", flat, "-c", "copy", "-movflags", "use_metadata_tags"],
    ...["-map_metadata", "-1", "-bitexact"],
    ...Object.entries(tags).flatMap(([key, value]) => ["-metadata", `${key}=${value}`]),
    video,
  );
  const coordinates = { "exif:GPSLatitude": 40.6892, "exif:GPSLongitude": -74.0445 };
  return sign(
    {
      format: "video/quicktime",
      assertions: [
        {
          label: "c2pa.metadata",
          data: {
            "@context": {
              exif: "http://ns.adobe.com/exif/1.0/",
              Iptc4xmpExt: "http://iptc.org/std/Iptc4xmpExt/2008-02-29/",
              xmpDM: "http://ns.adobe.com/xmp/1.0/DynamicMedia/",
            },
            "xmpDM:duration": 3,
            ...(gps ? { "Iptc4xmpExt:LocationCreated": [coordinates] } : {}),
          },
        },
        { label: "org.realreel.capture", data: { capturerUuid: "test" } },
      ],
    },
    { create: "http://cv.iptc.org/newscodes/digitalsourcetype/digitalCapture" },
    readFileSync(video),
    {},
  );
}

/** A video without its media data, as the website sends it to be checked. */
export function outlineOf(video: Buffer): Buffer {
  const start = video.indexOf("mdat") - 4;
  return Buffer.concat([video.subarray(0, start), video.subarray(start + video.readUInt32BE(start))]);
}

/** The same capture after the app timestamps it later: an Update Manifest on top. */
export function drain(capture: Buffer, tsaUrl: string, format = "image/jpeg"): Promise<Buffer> {
  return sign(
    { format },
    "update",
    capture,
    {
      thumbnail: { enabled: false },
      autoTimestampAssertion: { enabled: true, skipExisting: false, fetchScope: "parent" },
    },
    { tsaUrl },
  );
}

export async function readStore(
  bytes: Buffer,
  mimeType = "image/jpeg",
): Promise<ManifestStoreShape> {
  const reader = await Reader.fromAsset({ buffer: bytes, mimeType });
  return reader!.json() as unknown as ManifestStoreShape;
}

/** What a signed file records about the timestamp and certificate of the file it
 * was made from. Read with no anchors, so a trusted code can only be recorded. */
export async function recordedTrust(bytes: Buffer): Promise<string[]> {
  const store = await readStore(bytes);
  const [parent] = store.manifests![store.active_manifest!]!.ingredients!;
  const { success = [], informational = [], failure = [] } = parent!.validation_results!.activeManifest!;
  return [...success, ...informational, ...failure]
    .map(({ code }) => code)
    .filter((code) => /^(timeStamp|signingCredential)\.(un)?trusted$|\.expired$/.test(code))
    .sort();
}

/** The verifier's full verdict on an upload, with its database lookups stubbed.
 * An accepted upload must have used up its own challenge, for the user posting. */
export async function verifyUpload(
  assetBytes: Buffer,
  declaredLocation: "none" | "general" | "precise",
  { trustConfig }: SignerDeps,
  mimeType = "image/jpeg",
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
    assetBytes,
    mimeType,
    expectedUserId: "user",
    declaredLocation,
    trustConfig,
    datastore: { lookup: async () => row, burnWebUpload } as never,
  });
  expect(burned).toEqual([[CHALLENGE, "user"]]);
  return result;
}
