import * as Sentry from "@sentry/node";
import { expect, it } from "vitest";
import { initObservability } from "../src/observability.js";
import { buildServer } from "../src/server.js";
import { CHALLENGE, serve, testConfig, testDeps } from "./support.js";

it("describes each failed request in Sentry without its credentials", async () => {
  const sent: string[] = [];
  initObservability({ ...testConfig, sentryDsn: "http://key@127.0.0.1:9/1" });
  Sentry.getClient()!.on("beforeEnvelope", (envelope) => sent.push(JSON.stringify(envelope)));

  const storage = await serve((_req, res) => res.end("not a photo"));
  const { host } = new URL(storage.url);
  const config = { ...testConfig, assetStorageHostAllowlist: new Set([host]) };
  const app = buildServer(config, await testDeps([]));
  // Over a real socket: the SDK reads the request there.
  const url = await app.listen({ port: 0, host: "127.0.0.1" });
  const sign = (user: string, location: string) =>
    fetch(`${url}/sign`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${testConfig.sharedSecret}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        originalUrl: `${storage.url}/storage/v1/object/sign/web-originals/${user}/a.jpg?token=original-token`,
        outputUrl: `${storage.url}/storage/v1/object/upload/sign/media/${user}/b.jpg?token=output-token`,
        rotation: 90,
        mirrored: false,
        location,
        challenge: CHALLENGE,
      }),
    });
  const responses = await Promise.all([sign("user-1", "general"), sign("user-2", "precise")]);
  await app.close();
  storage.server.close();
  // Events are built after the response is sent.
  await Sentry.flush();

  expect(responses.map((response) => response.status)).toEqual([422, 422]);
  for (const [user, location] of [["user-1", "general"], ["user-2", "precise"]]) {
    const event = sent.find((envelope) => envelope.includes(`"user":{"id":"${user}"`));
    expect(event).toContain(
      `"upload":{"original":"${user}/a.jpg","output":"${user}/b.jpg","rotation":90,"mirrored":false,"location":"${location}","bytes":11}`,
    );
  }
  for (const value of [testConfig.sharedSecret, "original-token", "output-token", CHALLENGE, "ip_address"]) {
    expect(sent.join()).not.toContain(value);
  }
});
