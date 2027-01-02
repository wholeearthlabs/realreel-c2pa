// POST /verify must give up on a download that stalls after its headers.

import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("../src/db.js", () => ({
  initDb: vi.fn(),
  closeDbPool: vi.fn(),
  pingDb: vi.fn(),
  lookupSigningKeyRevocation: vi.fn(),
}));

import { buildServer } from "../src/server.js";
import { VerifyErrorCode } from "../src/errors.js";
import type { Config } from "../src/config.js";
import type { TrustConfig } from "../src/trust/types.js";

const config = {
  sharedSecret: "test-secret",
  assetStorageHostRegex: /^https:\/\//,
  assetStorageHostAllowlist: new Set(["abc.supabase.co"]),
  maxAssetBytes: 1024,
  isProduction: true,
} as Config;

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("POST /verify — download", () => {
  it("fails a body that never arrives", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    let started = () => {};
    const waiting = new Promise<void>((resolve) => (started = resolve));
    vi.stubGlobal("fetch", async (_url: string, { signal }: { signal: AbortSignal }) => ({
      status: 200,
      ok: true,
      headers: new Headers({ "content-length": "100" }),
      arrayBuffer: () =>
        new Promise((_, reject) => {
          signal.addEventListener("abort", () => reject(signal.reason));
          started();
        }),
    }));

    const fastify = buildServer({ config, trustConfig: { ocspHosts: [] } as unknown as TrustConfig });
    const answer = fastify.inject({
      method: "POST",
      url: "/verify",
      headers: { authorization: "Bearer test-secret" },
      payload: {
        signedUrl: "https://abc.supabase.co/object/sign/media/x.mp4",
        expectedUserId: "aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa",
        expectedEtag: "etag",
        expectedContentLength: 100,
        mimeType: "video/mp4",
        declaredLocation: "none",
      },
    });
    await waiting;
    vi.advanceTimersByTime(60_000);
    const res = await answer;
    expect(res.statusCode).toBe(502);
    expect(res.json().errorCode).toBe(VerifyErrorCode.STORAGE_FETCH_FAILED);
    await fastify.close();
  });
});
