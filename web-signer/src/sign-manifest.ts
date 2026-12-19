import { Builder, CallbackSigner, Context, Reader, type DestinationBufferAsset } from "@contentauth/c2pa-node";
import type { Manifest } from "@contentauth/c2pa-types";
import { WEB_UPLOAD_LABEL, type ManifestStoreShape } from "@realreel/c2pa-trust-core";
import { isParentUnstamped } from "@realreel/c2pa-trust-core/upload";
import {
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

// Room in the signature box for the timestamp token and COSE headers, on top
// of the certificate chain. The engine pads what's left.
const SIGNATURE_OVERHEAD_BYTES = 20_000;

export interface SignRequest {
  manifest: Manifest;
  /** The full-resolution original, whose validation is recorded in the claim. */
  original: { asset: MediaAsset; title: string };
  /** Also timestamp the original's signature, unless it has a timestamp. Its
   * certificate is then judged as of now, so the upload outlives it. */
  timestampOriginal: boolean;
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
  authorities: readonly string[] = TIMESTAMP_AUTHORITIES,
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
      errors[authority] = e instanceof Error ? e.message : String(e);
    }
  }
  throw new Error(`signing failed at every timestamp authority: ${JSON.stringify(errors)}`);
}

/** The key failed, so no other timestamp authority would help. */
class KeyFailure extends Error {}

async function signOnce(
  request: SignRequest,
  chainPem: Buffer,
  timestampAuthority: string,
): Promise<Buffer> {
  const { manifest, original, timestampOriginal, output, cover, key } = request;
  const builder = await Builder.withJsonAsync(
    manifest,
    new Context(signingSettings(request, timestampAuthority)),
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
      alg: "es384",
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
  await builder.signAsync(signer, output, destination).catch((e: unknown) => {
    throw keyError ? new KeyFailure("signing key failed", { cause: keyError }) : e;
  });
  const signed = destination.buffer;
  if (!signed) throw new Error("the engine returned no signed asset");
  if (timestampOriginal && isParentUnstamped(await readUnverified({ ...output, buffer: signed }))) {
    throw new Error("the original was left without a timestamp");
  }
  return signed;
}

async function readUnverified(asset: MediaAsset): Promise<ManifestStoreShape> {
  const reader = await Reader.fromAsset(asset, new Context({ verify: { verifyAfterReading: false } }));
  return reader!.json() as unknown as ManifestStoreShape;
}

// Same values as the native modules' SIGN_SETTINGS_JSON, which doesn't
// timestamp the original yet.
function signingSettings(
  { trustConfig, timestampOriginal, thumbnailLongEdge }: SignRequest,
  timestampAuthority: string,
): EngineSettings {
  return {
    // The verifier's own roots. It refuses an upload that records as untrusted
    // a capture it trusts, when an Update Manifest sits between the two.
    ...trustSettings(trustConfig),
    // The host alone: c2pa-rs matches no request against an entry with a path.
    core: { allowedNetworkHosts: [new URL(timestampAuthority).origin] },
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
      // skipExisting: given both, c2pa-rs uses the assertion's timestamp and
      // ignores the signature's own, the reverse of C2PA 2.5 §14.8.1.2. It skips
      // an original whose timestamp is from an authority we don't trust, too.
      autoTimestampAssertion: { enabled: timestampOriginal, skipExisting: true, fetchScope: "parent" },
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
