# @realreel/photo-attest

[![npm](https://img.shields.io/npm/v/@realreel/photo-attest)](https://www.npmjs.com/package/@realreel/photo-attest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/wholeearthlabs/realreel-c2pa/blob/main/LICENSE)
![iOS 16+](https://img.shields.io/badge/iOS-16%2B-lightgrey)
![Android API 28+](https://img.shields.io/badge/Android-API%2028%2B-lightgrey)

Expo native module for **hardware-bound C2PA capture signing** — the client half
of the [RealReel C2PA stack](https://github.com/wholeearthlabs/realreel-c2pa). It
mints a per-device signing key in secure hardware, attests the device to a
platform root, and signs captures so the
[verifier](https://github.com/wholeearthlabs/realreel-c2pa/tree/main/verifier)
can prove a photo or video came from a genuine, untampered device.

|                    | iOS                                   | Android                                              |
| ------------------ | ------------------------------------- | ---------------------------------------------------- |
| **Signing key**    | ECDSA P-256 in the Secure Enclave     | ECDSA P-256 in AndroidKeyStore (StrongBox, else TEE) |
| **Enrollment**     | App Attest (`DCAppAttestService`)     | Key Attestation certificate chain                    |
| **Every upload**   | Fresh App Attest assertion (Stage 2)  | Fresh Play Integrity token (Stage 2)                 |

Stage 1 (capture) carries no attestation envelope: device trust comes from
enrollment, and the per-upload envelope binds each upload to a fresh single-use
server challenge.

> [!IMPORTANT]
> **Reference implementation, best-effort support.** Published so the RealReel
> signing path is auditable and reusable, not as a turnkey dependency. Expect to
> adapt it.

## Install

```bash
npx expo install @realreel/photo-attest
```

Autolinked, but the build fails without this configuration:

```js
// app.config.js / app.json
export default {
  plugins: [
    // Wires the iOS Swift Package deps (c2pa-swift `C2PA` + swift-certificates
    // `X509`) into the Podfile on every prebuild.
    "@realreel/photo-attest",

    [
      "expo-build-properties",
      {
        ios: { deploymentTarget: "16.0" },
        android: {
          minSdkVersion: 28,
          extraMavenRepos: ["https://www.jitpack.io"],
          packagingOptions: { exclude: ["/META-INF/LICENSE.md"] },
        },
      },
    ],
  ],
};
```

Then regenerate the native projects: `npx expo prebuild --clean`.

Why each setting:

- **iOS deployment target 16.0** — `c2pa-swift`'s floor. It also needs an Xcode with
  Swift 6.3 or later.
- **Android `minSdkVersion` 28** — `c2pa-android`'s floor. Its AAR also needs
  `compileSdk` 36 or later, which Expo SDK 58's default meets.
- **JitPack** — `c2pa-android` (`com.github.contentauth:c2pa-android`) is
  distributed there.
- **Exclude `/META-INF/LICENSE.md`** — BouncyCastle 1.85+ ships one in each of
  bcprov, bcpkix and bcutil, and AGP doesn't drop the duplicate.

## API

Fully typed in `build/index.d.ts`. The web entry point is a stub that throws.

| Group              | Methods                                                                                           |
| ------------------ | ------------------------------------------------------------------------------------------------- |
| Capability         | `isHardwareSupported()`, `isAppAttestAvailable()`                                                 |
| Keys + enrollment  | `generateAndAttestKey()`, `generateKey()`, `getAttestation()` (iOS), `generateCSR()`, `getPublicKey()`, `hasKey()`, `deleteKey()` |
| Upload attestation | `generateCaptureAttestation()` (iOS App Attest), `generatePlayIntegrityToken()` (Android)          |
| Signing            | `signC2PACapture()`, `signC2PAUpload()`, `signTimestampUpdateManifest()`                           |
| Media library      | `overwriteMediaLibraryAsset()`                                                                     |

These are methods on `PhotoAttest` (the default export, also named);
`normalizeMediaPath` is a separate named export.

### Trust anchors at ingest

Pass `CLIENT_TRUST_ANCHORS` from `@realreel/c2pa-trust-core/trust-anchors` as
`trustAnchors` to `signC2PAUpload()` and `signTimestampUpdateManifest()`. c2pa-rs
validates the parent ingredient against those roots and records the outcome in the
signed manifest. Trust failures are recorded, never thrown, and anchors that are
missing or don't load are logged while the sign goes ahead without them.

### Timestamps

Pass `signC2PAUpload()` a `tsaUrl`, an RFC 3161 timestamp service. It stamps the
upload, and also a capture that has no timestamp of its own, so the upload stays
trusted after the capture's certificate expires. Without a `tsaUrl`, signing such a
capture fails with `C2PA_SIGN_FAILED`.

### File paths

Every path argument accepts a plain absolute path **or** a local `file://` URI, so
an Expo `MediaLibrary` / `ImagePicker` / `Camera` / `FileSystem` uri passes straight
through. Don't strip the scheme yourself: these URIs are percent-encoded, so a path
with a space would then not be found.

## License

[Apache-2.0](https://github.com/wholeearthlabs/realreel-c2pa/blob/main/LICENSE)
