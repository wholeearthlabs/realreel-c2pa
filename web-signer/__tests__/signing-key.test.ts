// Signing with Cloud KMS under a certificate from the CA issuer, against
// stand-ins for both and for Google's metadata server.

import { generateKeyPairSync, sign, verify } from "node:crypto";
import type { Server } from "node:http";
import { createServer } from "node:http2";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import * as Sentry from "@sentry/node";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { fromCa, holdCertificate, RETRY_MS } from "../src/certificate.js";
import { metadataServer, type GoogleIdentity } from "../src/google.js";
import { kmsKey } from "../src/kms.js";
import { initObservability } from "../src/observability.js";
import { signPhoto, type SignerDeps, type SignPhotoRequest } from "../src/signer.js";
import { derToRaw, signingKey, type Key } from "../src/signing-key.js";
import { makeStills } from "../src/transcoder.js";
import {
  CHALLENGE,
  deviceChain,
  idTokenFor,
  KMS_KEY,
  makeCapture,
  noDeadline,
  readStore,
  startCa,
  startKms,
  startMetadataServer,
  startTsa,
  testConfig,
  testDeps,
  verifyUpload,
} from "./support.js";

const DAY = 24 * 60 * 60 * 1000;

type Running = { server: Server; url: string };
let metadata: Running;
let tsa: Running;
let kms: Awaited<ReturnType<typeof startKms>>;
let ca: Awaited<ReturnType<typeof startCa>>;
let google: GoogleIdentity;
let key: Key;
let deps: SignerDeps;
let request: SignPhotoRequest;
const reported: string[] = [];

beforeAll(async () => {
  [metadata, tsa, kms, ca] = await Promise.all([startMetadataServer(), startTsa(), startKms(), startCa()]);
  google = metadataServer(metadata.url);
  key = await kmsKey(KMS_KEY, google, kms.url);
  deps = await testDeps([tsa.url, tsa.url]);
  request = {
    original: { bytes: await makeCapture(), title: "original.jpg" },
    outputTitle: "upload.jpg",
    edits: { rotation: 0, mirrored: false },
    location: "none",
    challenge: CHALLENGE,
  };
  initObservability({ ...testConfig, sentryDsn: "http://key@127.0.0.1:9/1" });
  // Not beforeEnvelope: with a release, which Sentry takes from CI's GITHUB_SHA,
  // the first error also sends a session update.
  Sentry.getClient()!.on("beforeSendEvent", (event) => reported.push(JSON.stringify(event)));
});
afterAll(() => {
  for (const { server } of [metadata, tsa, kms, ca]) server.close();
});

const certificateFor = (now?: () => number) => holdCertificate(fromCa(ca.url, key, google), key, now);

describe("Cloud KMS", () => {
  it("signs a photo the verifier accepts, timestamped, under a leaf from the CA", async () => {
    const certificate = certificateFor();
    const before = kms.state.signatures;
    const signed = await signPhoto(request, { ...deps, key: signingKey(key, certificate.chain) });

    await verifyUpload(signed.jpeg, "none", deps);
    const store = await readStore(signed.jpeg);
    const { signature_info } = store.manifests![store.active_manifest!]!;
    expect(signature_info).toMatchObject({ common_name: "RealReel Web" });
    expect(signature_info!.time).toBeTruthy();
    // The certificate request and the manifest.
    expect(kms.state.signatures - before).toBe(2);
    expect(ca.state.requests.at(-1)).toEqual({
      authorization: `Bearer ${idTokenFor("realreel-ca-issuer")}`,
    });
  });

  it("fails on a signature that doesn't verify, without trying another timestamp authority", async () => {
    const certificate = certificateFor();
    await certificate.chain();
    kms.state.wrongKey = true;
    try {
      await expect(
        signPhoto(request, { ...deps, key: signingKey(key, certificate.chain) }),
      ).rejects.toThrow("Cloud KMS returned a signature that does not verify");
    } finally {
      kms.state.wrongKey = false;
    }
  });
});

describe("the certificate", () => {
  it("is renewed past two thirds of its life, and kept while the CA fails", async () => {
    ca.state.days = 3;
    let now = Date.now();
    const certificate = certificateFor(() => now);
    const first = await certificate.chain();
    const asked = ca.state.requests.length;

    now += 2.1 * DAY;
    ca.state.down = true;
    const failures = reported.length;
    expect(await certificate.chain()).toEqual(first);
    await vi.waitFor(() => expect(reported.length).toBe(failures + 1));
    expect(reported.at(-1)).toContain("the CA issuer returned 500");
    expect(await certificate.chain()).toEqual(first);
    expect(ca.state.requests.length).toBe(asked + 1);

    ca.state.down = false;
    ca.state.days = 180;
    now += RETRY_MS;
    await certificate.chain();
    await vi.waitFor(async () => expect(await certificate.chain()).not.toEqual(first));
  });

  it("blocks signing once expired, until the CA answers again", async () => {
    ca.state.days = 3;
    let now = Date.now();
    const certificate = certificateFor(() => now);
    await certificate.chain();

    now += 3.1 * DAY;
    ca.state.down = true;
    await expect(certificate.chain()).rejects.toThrow("no valid signing certificate");
    ca.state.down = false;
    ca.state.days = 180;
    // Not asked again this soon.
    await expect(certificate.chain()).rejects.toThrow("no valid signing certificate");
    now += RETRY_MS;
    await expect(certificate.chain()).resolves.toBeInstanceOf(Buffer);
  });

  it("refuses a certificate for another key", async () => {
    ca.state.answer = deviceChain();
    try {
      await expect(certificateFor().chain()).rejects.toThrow("no valid signing certificate");
      await vi.waitFor(() => expect(reported.at(-1)).toContain("not for the signing key"));
    } finally {
      ca.state.answer = undefined;
    }
  });
});

it("calls the transcoder with an ID token for its own URL", async () => {
  const seen: (string | undefined)[] = [];
  const transcoder = createServer((req, res) => {
    seen.push(req.headers.authorization);
    req.resume().on("end", () => res.writeHead(500).end());
  });
  await new Promise<void>((done) => transcoder.listen(0, "127.0.0.1", done));
  const url = `http://127.0.0.1:${(transcoder.address() as AddressInfo).port}`;
  const video = fileURLToPath(import.meta.url);
  await expect(
    makeStills({ transcoderUrl: url, idToken: google.idToken }, video, noDeadline),
  ).rejects.toThrow("the transcoder returned 500");
  transcoder.close();
  expect(seen).toEqual([`Bearer ${idTokenFor(url)}`]);
});

it("turns DER signatures into COSE's r||s, short and long values alike", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-384" });
  const seen = new Set<string>();
  for (let i = 0; seen.size < 2; i++) {
    const data = Buffer.from(`message ${i}`);
    const raw = derToRaw(sign("sha384", data, privateKey));
    expect(verify("sha384", data, { key: publicKey, dsaEncoding: "ieee-p1363" }, raw)).toBe(true);
    // A leading zero byte in DER, or none to spare.
    if (raw[0]! >= 0x80 || raw[48]! >= 0x80) seen.add("long");
    if (raw[0] === 0 || raw[48] === 0) seen.add("short");
  }
});
