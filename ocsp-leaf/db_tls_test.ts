// Tests for the ledger connection's TLS policy.
//
// Run with:  deno task test   (from ocsp-leaf/)

import { databaseCaCert } from "./db-tls.ts";

const LOCAL = "postgres://postgres:postgres@127.0.0.1:54322/postgres";
const REMOTE =
  "postgresql://verifier_readonly.ref:pw@aws-0-us-east-2.pooler.supabase.com:6543/postgres";
const PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";

function assertThrows(fn: () => unknown, match: RegExp, label: string): void {
  try {
    fn();
  } catch (e) {
    if (match.test(String(e))) return;
    throw new Error(`${label}: threw the wrong error: ${e}`);
  }
  throw new Error(`${label}: expected a throw`);
}

Deno.test("db tls — a database on this machine needs no CA", () => {
  if (databaseCaCert(LOCAL, undefined) !== undefined) {
    throw new Error("expected undefined for a loopback database");
  }
});

Deno.test("db tls — a remote database without a CA refuses to start", () => {
  assertThrows(
    () => databaseCaCert(REMOTE, undefined),
    /DATABASE_CA_CERT/,
    "remote",
  );
  assertThrows(() => databaseCaCert(REMOTE, "  "), /DATABASE_CA_CERT/, "blank");
});

Deno.test("db tls — loopback is judged by the hosts postgres.js dials", () => {
  // new URL() sees 127.0.0.1; postgres.js dials db.example.com too.
  assertThrows(
    () =>
      databaseCaCert(
        "postgres://u:p@127.0.0.1#,db.example.com:6543/postgres",
        undefined,
      ),
    /DATABASE_CA_CERT/,
    "multi-host",
  );
});

Deno.test("db tls — accepts a PEM written on one line with \\n escapes", () => {
  const got = databaseCaCert(REMOTE, PEM.replace(/\n/g, "\\n"));
  if (got !== PEM) throw new Error(`expected the unescaped PEM, got ${got}`);
});

Deno.test("db tls — rejects a value that isn't a PEM certificate", () => {
  assertThrows(
    () => databaseCaCert(REMOTE, "prod-ca-2021.crt"),
    /PEM/,
    "not a PEM",
  );
});
