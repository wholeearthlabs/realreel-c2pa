// The web-signer's certificate route: who may ask, for which key, and when a
// new certificate is made. The signature is a stand-in; pki_ca_test.ts covers
// the chain.

import { assert, assertEquals, assertThrows } from "std/assert/mod.ts";
import * as asn1js from "asn1js";
import { createLocalJWKSet, exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  bytesToBase64,
  extractCSRSpkiDer,
  findExtensionByOid,
  parseCertFromPem,
  parseCSRFromPem,
} from "../_shared/attestation/pki.ts";
import {
  handleWebLeaf,
  WEB_LEAF_AUDIENCE,
  webLeafConfigFromEnv,
} from "./web_leaf.ts";
import type { WebLeafDeps } from "./web_leaf.ts";

const read = (path: string) =>
  Deno.readTextFileSync(new URL(path, import.meta.url));
const csrPem = read("../_shared/attestation/__fixtures__/sample_csr.pem");
const intermediatePem = read(
  "../../verifier/trust-sources/realreel/realreel-claim-signing-ca.pem",
);

const spki = extractCSRSpkiDer(parseCSRFromPem(csrPem)) as BufferSource;
const keyId = bytesToBase64(
  new Uint8Array(await crypto.subtle.digest("SHA-256", spki)),
);
const config = { serviceAccountId: "100000000000000000001", keyId };
const env = {
  WEB_SIGNER_SERVICE_ACCOUNT_ID: config.serviceAccountId,
  WEB_SIGNER_KEY_ID: keyId,
  LEAF_CPL_RECORD_UUID_WEB: "00000000-0000-4000-8000-000000000000",
};

function withEnv<T>(values: Partial<typeof env>, run: () => T): T {
  for (const name of Object.keys(env)) Deno.env.delete(name);
  for (const [name, value] of Object.entries(values)) Deno.env.set(name, value);
  return run();
}

const google = await generateKeyPair("RS256");
const googleKeys = createLocalJWKSet({
  keys: [{ ...(await exportJWK(google.publicKey)), alg: "RS256", kid: "g" }],
});

function idToken({
  sub = config.serviceAccountId,
  aud = WEB_LEAF_AUDIENCE,
  iss = "https://accounts.google.com",
  exp = "5m",
  key = google.privateKey,
} = {}): Promise<string> {
  return new SignJWT({}).setProtectedHeader({ alg: "RS256", kid: "g" })
    .setSubject(sub).setAudience(aud).setIssuer(iss).setExpirationTime(exp)
    .sign(key);
}

const daysFromNow = (days: number) =>
  new Date(Date.now() + days * 86_400_000).toISOString();
const row = (
  age: number,
  { revoked = false, superseded = false, platform = "web", key_id = keyId } =
    {},
) => ({
  platform,
  key_id,
  leaf_cert_pem: `leaf issued ${age} days ago`,
  issued_at: daysFromNow(-age),
  expires_at: daysFromNow(180 - age),
  revoked_at: revoked ? daysFromNow(-1) : null,
  superseded_at: superseded ? daysFromNow(-1) : null,
});

async function ask(
  {
    ledger = [] as ReturnType<typeof row>[],
    writeError = "",
    kmsMatches = true,
    ...options
  }: {
    ledger?: ReturnType<typeof row>[];
    writeError?: string;
    kmsMatches?: boolean;
    token?: string;
    keyId?: string;
    csrPem?: string;
  } = {},
) {
  const recorded: Record<string, string>[] = [];
  let signatures = 0;
  type Column = "platform" | "key_id" | "expires_at";
  let rows = ledger;
  const query = {
    select: () => query,
    eq: (column: Column, value: string) => {
      rows = rows.filter((r) => r[column] === value);
      return query;
    },
    order: (column: Column, { ascending }: { ascending: boolean }) => {
      const sign = ascending ? 1 : -1;
      const data = rows.toSorted((a, b) =>
        sign * a[column].localeCompare(b[column])
      );
      return Promise.resolve({ data, error: null });
    },
  };
  const deps = {
    googleKeys,
    makeServiceRoleClient: () => ({
      from: () => query,
      rpc: (name: string, args: Record<string, string>) => {
        assertEquals(name, "record_web_certificate");
        recorded.push(args);
        return Promise.resolve({
          error: writeError ? { message: writeError } : null,
        });
      },
    }),
    loadKmsCredentials: () => Promise.resolve({}),
    kmsSignDigest: () => {
      signatures++;
      return Promise.resolve(new Uint8Array([0x30, 6, 2, 1, 1, 2, 1, 1]));
    },
    getIntermediatePem: () => intermediatePem,
    ensureIntermediateMatchesKms: () =>
      kmsMatches ? Promise.resolve() : Promise.reject(new Error("mismatch")),
  } as unknown as WebLeafDeps;
  const response = await withEnv(env, async () =>
    handleWebLeaf(
      new Request("http://issuer/web-leaf", {
        method: "POST",
        headers: {
          Authorization: `Bearer ${options.token ?? await idToken()}`,
        },
        body: JSON.stringify({ csrPem: options.csrPem ?? csrPem }),
      }),
      { ...config, keyId: options.keyId ?? keyId },
      deps,
    ));
  return {
    status: response.status,
    body: await response.json(),
    recorded,
    signatures,
  };
}

Deno.test("web leaf: issues an AL1 RealReel Web certificate and records it", async () => {
  const { status, body, recorded } = await ask();
  assertEquals(status, 200);

  const [leafPem] = body.leafChainPEM.split(/(?<=-----END CERTIFICATE-----\n)/);
  const leaf = parseCertFromPem(leafPem);
  assertEquals(
    leaf.subject.typesAndValues.map((a) => a.value.valueBlock.value),
    ["US", "Whole Earth Labs LLC", "RealReel Web"],
  );
  assert(findExtensionByOid(leaf, "1.3.6.1.4.1.62558.4"), "CPL record");
  const level = findExtensionByOid(leaf, "1.3.6.1.4.1.62558.3")!;
  assertEquals(
    asn1js.fromBER(level as BufferSource).result.valueBlock.toString(),
    "1.3.6.1.4.1.62558.3.10",
  );
  const days = (leaf.notAfter.value.getTime() - Date.now()) / 86_400_000;
  assertEquals(Math.round(days), 180);

  assertEquals(recorded.length, 1);
  const serial = leaf.serialNumber.valueBlock.valueHexView.toHex();
  assertEquals(recorded[0].p_cert_serial_number, `${BigInt("0x" + serial)}`);
  assertEquals(recorded[0].p_cert_chain_pem, body.leafChainPEM);
  assertEquals(recorded[0].p_key_id, keyId);
  assertEquals(recorded[0].p_expires_at, leaf.notAfter.value.toISOString());
});

Deno.test("web leaf: keeps the current certificate until two thirds of its life", async () => {
  const current = await ask({
    ledger: [
      row(170),
      row(119),
      row(1, { platform: "ios" }),
      row(1, { key_id: "another key" }),
    ],
  });
  assertEquals(current.body.leafChainPEM, "leaf issued 119 days ago");
  assertEquals(current.signatures, 0);

  const due = await ask({ ledger: [row(121)] });
  assertEquals([due.status, due.signatures, due.recorded.length], [200, 1, 1]);

  const superseded = await ask({ ledger: [row(1, { superseded: true })] });
  assertEquals([superseded.status, superseded.signatures], [200, 1]);
});

Deno.test("web leaf: signs nothing when the KMS key isn't the intermediate's", async () => {
  const { status, signatures } = await ask({ kmsMatches: false });
  assertEquals([status, signatures], [500, 0]);
});

Deno.test("web leaf: a revoked certificate retires the key", async () => {
  const { status, signatures } = await ask({
    ledger: [row(1), row(130, { revoked: true })],
  });
  assertEquals([status, signatures], [403, 0]);
});

Deno.test("web leaf: refuses any other key, and a CSR its key didn't sign", async () => {
  const otherKey = await ask({ keyId: "A".repeat(43) + "=" });
  assertEquals([otherKey.status, otherKey.signatures], [403, 0]);

  const lines = csrPem.trim().split("\n");
  const last = lines.length - 2;
  lines[last] = (lines[last][0] === "A" ? "B" : "A") + lines[last].slice(1);
  const forged = await ask({ csrPem: lines.join("\n") });
  assertEquals([forged.status, forged.signatures], [400, 0]);
});

Deno.test("web leaf: only the web-signer's own Google token is accepted", async () => {
  const tokens = {
    "another service account": await idToken({ sub: "100000000000000000002" }),
    "another audience": await idToken({ aud: "https://example.com" }),
    "another issuer": await idToken({ iss: "https://example.com" }),
    "expired": await idToken({ exp: "-5m" }),
    "not Google's key": await idToken({
      key: (await generateKeyPair("RS256")).privateKey,
    }),
    "no token": "",
  };
  for (const [name, token] of Object.entries(tokens)) {
    const { status, signatures } = await ask({ token });
    assertEquals([status, signatures], [401, 0], name);
  }
});

Deno.test("web leaf: a certificate that can't be recorded is never returned", async () => {
  const { status, body } = await ask({ writeError: "connection lost" });
  assertEquals([status, body], [500, { error: "Issuance failed" }]);
});

Deno.test("web leaf config: all or nothing", () => {
  assertEquals(withEnv({}, webLeafConfigFromEnv), null);
  assertEquals(withEnv(env, webLeafConfigFromEnv), config);
  for (const name of Object.keys(env)) {
    assertThrows(
      () => withEnv({ ...env, [name]: "" }, webLeafConfigFromEnv),
      Error,
      name,
    );
  }
});
