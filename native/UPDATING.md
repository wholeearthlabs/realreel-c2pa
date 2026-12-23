# Updating the C2PA version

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
