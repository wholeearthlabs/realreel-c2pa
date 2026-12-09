// TLS policy for the ledger connection, same rule as verifier/src/config.ts.
// The responder signs whatever status the database returns, so the link must
// be encrypted and authenticated. Fail closed: a remote database needs
// DATABASE_CA_CERT; only one on this machine (local dev) may go without.

import postgres from "postgres";

/** PEM of the database server's CA, or undefined for a database on this
 *  machine. Throws for a remote database without one. */
export function databaseCaCert(
  databaseUrl: string,
  rawCaCert: string | undefined,
): string | undefined {
  // Env files often hold a PEM on one line with literal "\n" escapes.
  const pem = rawCaCert?.replace(/\\n/g, "\n").trim();
  if (pem) {
    if (!pem.includes("-----BEGIN CERTIFICATE-----")) {
      throw new Error(
        "DATABASE_CA_CERT must be a PEM certificate (-----BEGIN CERTIFICATE-----)",
      );
    }
    return pem;
  }
  if (isLoopbackDatabase(databaseUrl)) return undefined;
  throw new Error(
    "DATABASE_CA_CERT is required: refusing to connect to a remote database " +
      "without verified TLS (Supabase: prod-ca-2021.crt)",
  );
}

// Ask postgres.js which hosts it will dial: its URL parsing differs from
// new URL(). Building the client opens no connection.
function isLoopbackDatabase(databaseUrl: string): boolean {
  try {
    const hosts = postgres(databaseUrl).options.host;
    return hosts.every((h) => h === "localhost" || h === "127.0.0.1");
  } catch {
    return false;
  }
}
