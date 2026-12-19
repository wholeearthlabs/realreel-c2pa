---
"@realreel/c2pa-trust-core": patch
"@realreel/verifier": patch
---

`findRecordedBindingViolation` also reads the hash check recorded on an upload's entry for a timestamp Update Manifest, and refuses a failure there (`PARENT_BINDING_FAILED`).
