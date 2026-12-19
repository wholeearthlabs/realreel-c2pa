---
"@realreel/photo-attest": minor
---

c2pa-swift 0.1.0 and c2pa-android 0.1.2 (c2pa-rs 0.92). `signC2PAUpload()` and `signTimestampUpdateManifest()` take `trustAnchors`, the two lists of trust-core's `CLIENT_TRUST_ANCHORS`, in place of `trustAnchorsPem`. An offline capture stamped in time is accepted when it is uploaded after its certificate expires. A signature makes one request to its timestamp service, for up to 10 seconds. Hashing a large video on Android reads 16 MB at a time instead of 256 MB. Building for iOS needs Swift 6.3 or later.
