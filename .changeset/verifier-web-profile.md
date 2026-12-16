---
"@realreel/verifier": minor
---

Accepts uploads signed by the web-signer, under a new `realreel_web` verification profile: every check of a device upload, with a single-use challenge issued to the posting user in place of the device attestation. `VerifierDatastore` gains `burnWebUpload`, which the Postgres adapter maps to `burn_web_upload_challenge(text, uuid)`.
