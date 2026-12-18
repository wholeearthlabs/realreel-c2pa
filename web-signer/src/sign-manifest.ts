import { Builder, CallbackSigner, type DestinationBufferAsset } from "@contentauth/c2pa-node";
import type { Manifest } from "@contentauth/c2pa-types";
import { WEB_UPLOAD_LABEL } from "@realreel/c2pa-trust-core";
import {
  pemBundle,
  trustSettings,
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
  // Deprecated, but a Context drops timestamp anchors until c2pa-node 0.12.4.
  const builder = Builder.withJson(
    manifest,
    signingSettings(trustConfig, timestampAuthority, thumbnailLongEdge),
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
): string {
  const tsaAnchorsPem = pemBundle(tsaRoots.filter(({ id }) => RECORDED_TSA_ROOTS.has(id)));
  return JSON.stringify({
    trust: trustSettings({ signerAnchorsPem, tsaAnchorsPem }),
    core: { allowed_network_hosts: timestampAuthority ? [timestampAuthority] : [] },
    verify: {
      verify_trust: true,
      verify_timestamp_trust: true,
      verify_after_sign: false,
      remote_manifest_fetch: false,
      ocsp_fetch: false,
    },
    builder: {
      auto_timestamp_assertion: { enabled: false },
      thumbnail: { enabled: true, ...(thumbnailLongEdge ? { long_edge: thumbnailLongEdge } : {}) },
      created_assertion_labels: [
        "c2pa.actions",
        "c2pa.ingredient",
        "c2pa.thumbnail.claim",
        "c2pa.thumbnail.ingredient",
        "c2pa.time-stamp",
        "c2pa.metadata",
        "org.realreel.upload",
        WEB_UPLOAD_LABEL,
      ],
      actions: { all_actions_included: true },
    },
  });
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
