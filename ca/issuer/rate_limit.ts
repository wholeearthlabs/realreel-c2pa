// Postgres-backed rate limiter for the issuer service, call-compatible with
// ../_shared/rate_limit.ts. That one is a Deno KV limiter, and Deno.openKv
// doesn't exist outside Deno Deploy, so on Cloud Run it would fail open on
// every call and enrollment would be unthrottled.
//
// Backed by a `check_rate_limit(p_prefix text, p_identity text, p_windows
// jsonb)` RPC that the deployment's database provides, executable by the
// service role only. It returns one row `{ allowed, retry_after }`, checking
// `windows` in order and stopping at the first breached one, so pass them
// SHORTEST-FIRST. Buckets are keyed by prefix + identity, so the same limits
// hold across every deployment of a function that shares the database.
//
// Fails open on a database outage, matching the posture of the other limiter:
// availability over strict throttling. A missing or ungranted RPC is a
// deployment error, not an outage, so it throws instead: failing open there
// would leave enrollment unthrottled with nothing to show for it.

import type { SupabaseClient } from "@supabase/supabase-js";
import { makeServiceRoleClient } from "../_shared/auth.ts";
import type {
  RateLimitResult,
  RateLimitWindow,
} from "../_shared/rate_limit.ts";

// PostgREST's "function not found" and Postgres's insufficient_privilege.
const MISCONFIGURED = new Set(["PGRST202", "42501"]);

interface CheckRateLimitRow {
  allowed: boolean;
  retry_after: number;
}

export async function enforceRateLimit(
  prefix: string,
  identityKey: string,
  windows: ReadonlyArray<RateLimitWindow>,
  makeClient: () => SupabaseClient = makeServiceRoleClient,
): Promise<RateLimitResult> {
  try {
    const { data, error } = await makeClient().rpc("check_rate_limit", {
      p_prefix: prefix,
      p_identity: identityKey,
      p_windows: windows.map((w) => ({ window_sec: w.windowSec, max: w.max })),
    });
    if (error) throw error;

    const row = (Array.isArray(data) ? data[0] : data) as
      | CheckRateLimitRow
      | undefined;
    if (!row) {
      console.warn(`[${prefix}] rate-limit returned no row, failing open`);
      return { ok: true };
    }
    // Only an explicit `false` blocks: a shape drift degrades to open, never to
    // blocking every enrollment.
    if (row.allowed === false) {
      return { ok: false, retryAfter: row.retry_after ?? 0 };
    }
    return { ok: true };
  } catch (err) {
    const code = (err as { code?: unknown })?.code;
    if (typeof code === "string" && MISCONFIGURED.has(code)) {
      console.error(`[${prefix}] check_rate_limit is unusable (${code}):`, err);
      throw err;
    }
    console.warn(`[${prefix}] rate-limit check failed, failing open:`, err);
    return { ok: true };
  }
}
