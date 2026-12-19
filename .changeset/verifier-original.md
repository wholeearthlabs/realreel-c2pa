---
"@realreel/verifier": minor
---

New `./original` entry point: the checks `/verify` runs on an upload's capture, run on the capture file itself, so another service can refuse a capture before it is uploaded. The revoked-key lookup stays in `/verify`, which behaves as before.
