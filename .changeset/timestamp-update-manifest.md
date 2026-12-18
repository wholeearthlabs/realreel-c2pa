---
"@realreel/c2pa-trust-core": minor
---

`isTimestampUpdateManifest` matches only what the app adds to an offline capture: a `c2pa.time-stamp` assertion, no action but `c2pa.opened`, one `parentOf` ingredient, a phone's RealReel certificate and no `org.realreel.*` assertion. An upload that timestamps its capture no longer matches, so the preflight gate calls one that is uploaded again `EDITED`. `./upload` gains `isParentUnstamped`, for a signer to check that an upload doesn't leave its capture without a timestamp.
