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
> signing path is auditable and reusable, not as a turnkey dependency. The native
> Swift / Kotlin compiles only inside a full Expo + Xcode / Gradle app, and has
> hard build prerequisites (below). Expect to adapt it.

## Install

```bash
npx expo install @realreel/photo-attest
```

Autolinked — no manual native linking — but the build fails without the
configuration below.

## Required configuration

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

Why each setting (kept explicit so your app stays in control of its min versions
and repositories):

- **iOS deployment target 16.0** — `c2pa-swift`'s floor.
- **Android `minSdkVersion` 28** — `c2pa-android`'s floor. Its AAR also needs
  `compileSdk` 36 (Expo SDK 57's default).
- **JitPack** — `c2pa-android` (`com.github.contentauth:c2pa-android`) is
  distributed there.
- **Exclude `/META-INF/LICENSE.md`** — BouncyCastle 1.85+ ships one in each of
  bcprov, bcpkix and bcutil, and AGP doesn't drop the duplicate.

The config plugin does only what has no other path: it attaches the two Swift
Packages to the **PhotoAttest pod target** alone, since attaching them to the
app target too causes a duplicate-symbol explosion. See `plugin/src/index.ts`
and `ios/PhotoAttest.podspec`.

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

`signC2PAUpload()` and `signTimestampUpdateManifest()` take `trustAnchors`: the
signer and timestamp roots that c2pa-rs validates the parent ingredient against,
recording the outcome in the signed `c2pa.ingredient.v3` `validationResults`.
C2PA generator conformance requires consulting the CA and TSA Trust Lists at
ingest. Pass `CLIENT_TRUST_ANCHORS` from
`@realreel/c2pa-trust-core/trust-anchors`. Trust failures are recorded, never
thrown. Anchors that are missing or that the native build can't load are logged,
and the sign goes ahead without them; see the option's JSDoc.

### File paths

Every path argument accepts a plain absolute path **or** a local `file://` URI,
so an Expo `MediaLibrary` / `ImagePicker` / `Camera` / `FileSystem` uri passes
straight through:

```ts
// file:///storage/emulated/0/Download/Quick%20Share/capture.jpg
const parent = await new MediaLibrary.Asset(id).getUri();

await PhotoAttest.signC2PAUpload(alias, transformedPath, {
  parentMediaPath: parent,
  certChainPEM,
  actions,
});
```

Don't hand-strip the scheme. Both platforms percent-encode these URIs, so
`uri.replace('file://', '')` leaves a `%20` wherever the path has a space, and
the file is then quietly not found. The bridge converts for you (and exports
`normalizeMediaPath` if you need it directly); a plain path passes through
untouched.

## Updating the C2PA version

`ios/C2PA.version` pins `c2pa-swift` — the config plugin
reads it at prebuild — and `android/build.gradle` pins `c2pa-android`. Keep the
two in lockstep.

- The plugin's exact swift-certificates pin (`SWIFT_CERT_VERSION`) must satisfy
  the new c2pa-swift's `Package.swift` floor, or SPM resolution fails.
- An existing `ios/` keeps the old injected Podfile snippet — regenerate with
  `npx expo prebuild --clean`.
- Check which c2pa-rs each release embeds before bumping: c2pa-swift's
  `Configurations/Base.xcconfig` (`C2PA_VERSION`) and c2pa-android's
  `library/gradle.properties` (`c2paVersion`).
- c2pa-swift's `Package.swift` sets the oldest Swift, and so the oldest Xcode,
  that can build it (0.1.0: Swift 6.3).
- A consuming app that reads manifests with its own module moves to the same
  versions.

c2pa-rs ignores a settings key it doesn't know, so a renamed or removed one
fails silently. On every bump, check the keys in both platforms' settings JSON
against c2pa-rs `sdk/src/settings/`, and that a second settings update still
rejects an unreadable anchor (`settingsWithTrustAnchors` on Android,
`contextWithTrustAnchors` on iOS).

Then test on an iPhone and an Android phone:

- A photo and a video: capture, upload, an offline capture stamped by the
  drain, and one uploaded before the drain. Each upload passes the verifier.
- An upload has a `c2pa.time-stamp` keyed to its capture only when the capture
  had no timestamp.
- The upload's recorded ingredient shows `signingCredential.trusted` and
  `timeStamp.trusted`. `untrusted` means the anchors didn't load.
- Photos have a claim thumbnail, the drain's manifest has a `c2pa.time-stamp`
  and no thumbnail, and every assertion is in `created_assertions`.
- A dev build given a truncated PEM in `trustAnchors` still signs and logs
  `trust-anchor settings load failed`.

## Roadmap

iOS SPM wiring goes through the config plugin because React Native's
`spm_dependency` (0.88) doesn't support a second pod importing the same package,
such as an app's own module that reads manifests with `C2PA`. It builds each
static pod that declares a package into the shared products dir, but rewrites
the moved module map path only for the app target, so a pod that depends on
PhotoAttest can't find it; and two such pods' module maps clash in that one
directory. Once React Native handles both, this module can declare its packages
in the podspec and drop the Podfile injection.

## License

[Apache-2.0](https://github.com/wholeearthlabs/realreel-c2pa/blob/main/LICENSE)
