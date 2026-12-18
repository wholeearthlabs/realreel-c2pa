import { Builder, CallbackSigner, Context, type DestinationBufferAsset } from "@contentauth/c2pa-node";
import type { Manifest } from "@contentauth/c2pa-types";
import { WEB_UPLOAD_LABEL } from "@realreel/c2pa-trust-core";
import {
  pemBundle,
  trustSettings,
  type EngineSettings,
  type MediaAsset,
  type TrustConfig,
} from "@realreel/verifier/original";
import * as Sentry from "@sentry/node";
import { COVER_RESOURCE } from "./manifest.js";
import type { SigningKey } from "./signing-key.js";

/** Tried in order. SSL.com's C2PA service is on the C2PA TSA list, so other
 * validators still trust a signature it stamped once the certificate lapses.
 * DigiCert's general service isn't. */
const TIMESTAMP_AUTHORITIES = ["https://ts-c2pa.ssl.com/ecc", "http://timestamp.digicert.com"];

/** Whose timestamps on the original a claim may record as trusted: the C2PA TSA
 * list's and DigiCert's. The verifier also accepts SSL.com's general service,
 * for the app's uploads. */
const RECORDED_TSA_ROOTS = new Set(["c2pa-tsa-list", "digicert-tsa"]);

// The engine's HTTP client has no timeout, so a stalled authority would
// otherwise hold the request instead of falling through to the next.
const SIGN_TIMEOUT_MS = 15_000;

// Room in the signature box for the timestamp token and COSE headers, on top
// of the certificate chain. The engine pads what's left.
const SIGNATURE_OVERHEAD_BYTES = 20_000;

export interface SignRequest {
  manifest: Manifest;
  /** The full-resolution original, whose validation is recorded in the claim. */
  original: { asset: MediaAsset; title: string };
  output: { buffer: Buffer; mimeType: string };
  /** The JPEG the manifest of a video names as its thumbnail. */
  cover?: Buffer;
  /** Long edge of the claim thumbnail the engine makes. Its default is 1024. */
  thumbnailLongEdge?: number;
  trustConfig: TrustConfig;
  key: SigningKey;
}

export async function signManifest(
  request: SignRequest,
  authorities: readonly (string | undefined)[] = TIMESTAMP_AUTHORITIES,
): Promise<Buffer> {
  const chainPem = await request.key.chain();
  const errors: Record<string, string> = {};
  for (const [tier, authority] of authorities.entries()) {
    try {
      const signed = await signOnce(request, chainPem, authority);
      if (tier > 0) {
        Sentry.captureMessage("C2PA timestamp authority fallback engaged", {
          level: "warning",
          fingerprint: ["c2pa-tsa-fallback-engaged"],
          tags: { category: "c2pa.tsa", succeededAt: authority },
          extra: { errors },
        });
      }
      return signed;
    } catch (e) {
      if (e instanceof KeyFailure) throw e.cause;
      // Any other failure moves on: the engine doesn't say which ones are the
      // authority's, and another kind fails the same way again.
      errors[authority ?? "none"] = e instanceof Error ? e.message : String(e);
    }
  }
  throw new Error(`signing failed at every timestamp authority: ${JSON.stringify(errors)}`);
}

/** The key failed, so no other timestamp authority would help. */
class KeyFailure extends Error {}

async function signOnce(
  { manifest, original, output, cover, thumbnailLongEdge, trustConfig, key }: SignRequest,
  chainPem: Buffer,
  timestampAuthority: string | undefined,
): Promise<Buffer> {
  const builder = await Builder.withJsonAsync(
    manifest,
    new Context(signingSettings(trustConfig, timestampAuthority, thumbnailLongEdge)),
  );
  // Adds c2pa.opened for the parent.
  builder.setIntent("edit");
  await builder.addIngredient(
    JSON.stringify({ title: original.title, relationship: "parentOf" }),
    original.asset,
  );
  if (cover) await builder.addResource(COVER_RESOURCE, { buffer: cover, mimeType: "image/jpeg" });
  let keyError: unknown;
  const signer = CallbackSigner.newSigner(
    {
      alg: "es256",
      certs: [chainPem],
      reserveSize: SIGNATURE_OVERHEAD_BYTES + chainPem.length,
      tsaUrl: timestampAuthority,
      directCoseHandling: false,
    },
    (data) =>
      key.sign(data).catch((e: unknown) => {
        keyError = e;
        throw e;
      }),
  );
  const destination: DestinationBufferAsset = { buffer: null };
  await withTimeout(builder.signAsync(signer, output, destination)).catch((e: unknown) => {
    throw keyError ? new KeyFailure("signing key failed", { cause: keyError }) : e;
  });
  if (!destination.buffer) throw new Error("the engine returned no signed asset");
  return destination.buffer;
}

// Same values as the native modules' SIGN_SETTINGS_JSON.
function signingSettings(
  { signerAnchorsPem, tsaRoots }: TrustConfig,
  timestampAuthority: string | undefined,
  thumbnailLongEdge: number | undefined,
): EngineSettings {
  const tsaAnchorsPem = pemBundle(tsaRoots.filter(({ id }) => RECORDED_TSA_ROOTS.has(id)));
  return {
    ...trustSettings({ signerAnchorsPem, tsaAnchorsPem }),
    // The host alone: c2pa-rs matches no request against an entry with a path.
    core: { allowedNetworkHosts: timestampAuthority ? [new URL(timestampAuthority).origin] : [] },
    verify: {
      verifyTrust: true,
      verifyTimestampTrust: true,
      verifyAfterSign: false,
      remoteManifestFetch: false,
      ocspFetch: false,
    },
    // c2pa-node's type leaves most of these out, but it passes them on.
    builder: {
      generateC2paArchive: true,
      autoTimestampAssertion: { enabled: false },
      thumbnail: { enabled: true, ...(thumbnailLongEdge ? { longEdge: thumbnailLongEdge } : {}) },
      createdAssertionLabels: [
        "c2pa.actions",
        "c2pa.ingredient",
        "c2pa.thumbnail.claim",
        "c2pa.thumbnail.ingredient",
        "c2pa.time-stamp",
        "c2pa.metadata",
        "org.realreel.upload",
        WEB_UPLOAD_LABEL,
      ],
      actions: { allActionsIncluded: true },
    } as EngineSettings["builder"],
  };
}

function withTimeout<T>(work: Promise<T>): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(
      () => reject(new Error(`no signature after ${SIGN_TIMEOUT_MS} ms`)),
      SIGN_TIMEOUT_MS,
    );
  });
  return Promise.race([work, timeout]).finally(() => clearTimeout(timer));
}
