// A missing or ungranted check_rate_limit must stop enrollment, while a
// database outage still lets it through.

import { assertEquals, assertRejects } from "std/assert/mod.ts";
import type { SupabaseClient } from "@supabase/supabase-js";
import { enforceRateLimit } from "./rate_limit.ts";

const WINDOWS = [{ windowSec: 3600, max: 5 }];

function clientReturning(error: unknown): () => SupabaseClient {
  return () =>
    ({
      rpc: () => Promise.resolve({ data: null, error }),
    }) as unknown as SupabaseClient;
}

for (const code of ["PGRST202", "42501"]) {
  Deno.test(`rate limit: ${code} (RPC unusable) throws instead of failing open`, async () => {
    await assertRejects(() =>
      enforceRateLimit("t", "user", WINDOWS, clientReturning({ code }))
    );
  });
}

Deno.test("rate limit: a database outage fails open", async () => {
  const result = await enforceRateLimit(
    "t",
    "user",
    WINDOWS,
    clientReturning({ code: "08006", message: "connection failure" }),
  );
  assertEquals(result, { ok: true });
});
