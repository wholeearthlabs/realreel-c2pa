// Tokens for this service's own Google account, from the metadata server beside
// it on Cloud Run. The server keeps them fresh, so each call asks it again.

export interface GoogleIdentity {
  /** An OAuth access token, for Google's APIs. */
  accessToken(): Promise<string>;
  /** A Google-signed ID token for `audience`. */
  idToken(audience: string): Promise<string>;
}

const METADATA_URL = "http://metadata.google.internal";
const TIMEOUT_MS = 10_000;

export function metadataServer(base = METADATA_URL): GoogleIdentity {
  const get = async (path: string): Promise<Response> => {
    const response = await fetch(
      `${base}/computeMetadata/v1/instance/service-accounts/default/${path}`,
      { headers: { "Metadata-Flavor": "Google" }, signal: AbortSignal.timeout(TIMEOUT_MS) },
    );
    if (!response.ok) throw new Error(`the metadata server returned ${response.status}`);
    return response;
  };
  return {
    accessToken: async () => ((await (await get("token")).json()) as { access_token: string }).access_token,
    idToken: async (audience) =>
      (await get(`identity?audience=${encodeURIComponent(audience)}`)).text(),
  };
}
