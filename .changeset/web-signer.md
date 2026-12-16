---
"@realreel/web-signer": minor
---

New service that signs photo uploads made from the RealReel website. `POST /check` runs the capture gate on an original, and `POST /sign` runs the verifier's capture checks too, applies the app's edits and signs the Stage 2 manifest.
