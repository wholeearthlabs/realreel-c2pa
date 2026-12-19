// The signing key's certificate. The CA issuer hands out the current one, asked
// for at startup and again once it is past two thirds of its life. A failed
// renewal keeps the leaf until it expires, and an expired leaf blocks signing
// until a renewal succeeds.

import { X509Certificate } from "node:crypto";
import { readFile } from "node:fs/promises";
import * as Sentry from "@sentry/node";
import type { GoogleIdentity } from "./google.js";
import type { Key } from "./signing-key.js";

/** Returns a PEM chain, leaf first, without the root. */
export type ChainSource = () => Promise<Buffer>;

/** The ID token's audience, which ca/issuer/web_leaf.ts checks. */
const CA_AUDIENCE = "realreel-ca-issuer";
/** Room for the issuer's cold start and its own KMS signature. */
const CA_TIMEOUT_MS = 30_000;
/** Between two requests for a certificate, whatever came of the first. */
export const RETRY_MS = 60_000;

interface Leaf {
  chainPem: Buffer;
  serial: string;
  renewAt: number;
  expiresAt: number;
}

function readLeaf(chainPem: Buffer, key: Key, now: number): Leaf {
  // The first certificate.
  const cert = new X509Certificate(chainPem);
  if (!cert.publicKey.equals(key.publicKey)) {
    throw new Error("the certificate is not for the signing key");
  }
  const from = cert.validFromDate.getTime();
  const to = cert.validToDate.getTime();
  if (now >= to) throw new Error(`the certificate expired on ${cert.validTo}`);
  return { chainPem, serial: cert.serialNumber, renewAt: from + ((to - from) * 2) / 3, expiresAt: to };
}

export interface Certificate {
  /** The chain of a leaf valid now. Waits for a request already made, or makes
   * one, when there is no such leaf. */
  chain(): Promise<Buffer>;
  /** Asks the source now. A failure goes to Sentry, not to the caller. */
  refresh(): Promise<void>;
}

export function holdCertificate(source: ChainSource, key: Key, now = Date.now): Certificate {
  let leaf: Leaf | undefined;
  let asking: Promise<void> | undefined;
  let askedAt = -Infinity;

  async function ask(): Promise<void> {
    askedAt = now();
    try {
      const fresh = readLeaf(await source(), key, now());
      if (fresh.serial !== leaf?.serial) {
        console.info(`signing certificate ${fresh.serial}, valid until ${new Date(fresh.expiresAt).toISOString()}`);
      }
      leaf = fresh;
    } catch (e) {
      console.error("no signing certificate from its source:", e);
      Sentry.captureException(e, { fingerprint: ["web-signer-certificate"] });
    }
  }
  const refresh = () => (asking ??= ask().finally(() => (asking = undefined)));
  const valid = () => leaf !== undefined && now() < leaf.expiresAt;

  return {
    refresh,
    async chain() {
      const mayAsk = now() - askedAt >= RETRY_MS;
      if (!valid()) {
        if (asking || mayAsk) await refresh();
      } else if (now() >= leaf!.renewAt && mayAsk) {
        void refresh();
      }
      if (!valid()) throw new Error("no valid signing certificate");
      return leaf!.chainPem;
    },
  };
}

/** The CA issuer's current leaf for `key`, which may be a new one. */
export function fromCa(url: string, key: Key, google: GoogleIdentity): ChainSource {
  return async () => {
    const response = await fetch(`${url}/web-leaf`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${await google.idToken(CA_AUDIENCE)}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ csrPem: await certificateRequest(key) }),
      signal: AbortSignal.timeout(CA_TIMEOUT_MS),
    });
    if (!response.ok) {
      throw new Error(`the CA issuer returned ${response.status}: ${(await response.text()).slice(0, 500)}`);
    }
    return Buffer.from(((await response.json()) as { leafChainPEM: string }).leafChainPEM);
  };
}

/** A chain from a file, for local runs. Checked at startup. */
export async function fromFile(path: string, key: Key): Promise<ChainSource> {
  const chainPem = await readFile(path);
  readLeaf(chainPem, key, Date.now());
  return async () => chainPem;
}

function der(tag: number, ...parts: Buffer[]): Buffer {
  const body = Buffer.concat(parts);
  const n = body.length;
  const length = n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
}

// The CA sets the certificate's subject itself. This one says what it is for.
const SUBJECT = der(
  0x30,
  ...(
    [
      ["550406", 0x13, "US"],
      ["55040a", 0x0c, "Whole Earth Labs LLC"],
      ["550403", 0x0c, "RealReel Web"],
    ] as const
  ).map(([oid, type, value]) =>
    der(0x31, der(0x30, der(0x06, Buffer.from(oid, "hex")), der(type, Buffer.from(value)))),
  ),
);
const ECDSA_WITH_SHA384 = der(0x30, der(0x06, Buffer.from("2a8648ce3d040303", "hex")));

/** A PKCS#10 request signed by `key`, which proves to the CA that we hold it. */
export async function certificateRequest(key: Key): Promise<string> {
  const spki = key.publicKey.export({ type: "spki", format: "der" });
  const info = der(0x30, der(0x02, Buffer.of(0)), SUBJECT, spki, der(0xa0));
  const request = der(0x30, info, ECDSA_WITH_SHA384, der(0x03, Buffer.of(0), await key.sign(info)));
  const lines = request.toString("base64").match(/.{1,64}/g)!.join("\n");
  return `-----BEGIN CERTIFICATE REQUEST-----\n${lines}\n-----END CERTIFICATE REQUEST-----\n`;
}
