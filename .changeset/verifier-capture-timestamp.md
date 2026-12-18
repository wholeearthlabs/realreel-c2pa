---
"@realreel/verifier": patch
---

Uploads can timestamp the capture they were made from. The verifier takes its definition of a timestamp Update Manifest from trust-core, so a parent that isn't one is refused as an edited capture (`SIGNATURE_INVALID`), whatever kept it from matching.
