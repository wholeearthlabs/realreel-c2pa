---
"@realreel/photo-attest": minor
---

`signC2PAUpload()` also timestamps a capture that has no timestamp, in the upload's own `c2pa.time-stamp` assertion, so the upload stays trusted after the capture's certificate expires. It fails with `C2PA_SIGN_FAILED` rather than leave such a capture without one, so it needs a `tsaUrl` for them. A location redaction reaches the capture only past a manifest that trust-core's `isTimestampUpdateManifest` matches.
