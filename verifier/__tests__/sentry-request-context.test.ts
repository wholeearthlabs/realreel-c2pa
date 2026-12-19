import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, it, vi } from "vitest";

vi.mock("../src/db.js", () => ({
  initDb: vi.fn(),
  closeDbPool: vi.fn(),
  pingDb: vi.fn(),
  lookupSigningKeyRevocation: vi.fn(),
}));

import type { Config } from "../src/config.js";
import { initObservability, Sentry } from "../src/observability.js";
import { buildServer } from "../src/server.js";
import type { TrustConfig } from "../src/trust/types.js";

it("describes each failed request in Sentry without its credentials", async () => {
  // Storage that answers as it does when the object changed after signing.
  const storage = createServer((_req, res) => res.writeHead(412).end());
  await new Promise<void>((done) => storage.listen(0, "127.0.0.1", done));
  const host = `127.0.0.1:${(storage.address() as AddressInfo).port}`;
  const config: Config = {
    port: 0,
    trustSourcesPath: "(unused)",
    sharedSecret: "test-secret",
    databaseUrl: "(unused)",
    databaseCaCert: undefined,
    assetStorageHostRegex: /^http:\/\//,
    assetStorageHostAllowlist: new Set([host]),
    maxAssetBytes: 1024,
    sentryDsn: "http://key@127.0.0.1:9/1",
    isProduction: true,
    playIntegrity: undefined,
    attestationRequired: false,
    networkRevocation: false,
  };
  const sent: string[] = [];
  initObservability(config);
  Sentry.getClient()!.on("beforeEnvelope", (envelope) => sent.push(JSON.stringify(envelope)));

  const app = buildServer({ config, trustConfig: { ocspHosts: [] } as unknown as TrustConfig });
  // Over a real socket: the SDK reads the request there.
  const url = await app.listen({ port: 0, host: "127.0.0.1" });
  const verify = (user: string) =>
    fetch(`${url}/verify`, {
      method: "POST",
      headers: { authorization: "Bearer test-secret", "content-type": "application/json" },
      body: JSON.stringify({
        signedUrl: `http://${host}/media/${user}/a.jpg?token=url-token`,
        expectedUserId: user,
        expectedEtag: "etag",
        expectedContentLength: 10,
        mimeType: "image/jpeg",
        declaredLocation: "general",
      }),
    });
  const responses = await Promise.all([verify("user-1"), verify("user-2")]);
  await app.close();
  storage.close();
  // Events are built after the response is sent.
  await Sentry.flush();

  expect(responses.map((response) => response.status)).toEqual([422, 422]);
  for (const user of ["user-1", "user-2"]) {
    const event = sent.find(
      (envelope) => envelope.includes("toctou_detected") && envelope.includes(`"user":{"id":"${user}"`),
    );
    expect(event).toContain(
      `"upload":{"path":"/media/${user}/a.jpg","etag":"etag","mimeType":"image/jpeg","bytes":10,"location":"general"}`,
    );
  }
  for (const value of ["test-secret", "url-token", "ip_address"]) {
    expect(sent.join()).not.toContain(value);
  }
});
