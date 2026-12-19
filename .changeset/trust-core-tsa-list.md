---
"@realreel/c2pa-trust-core": minor
---

`CLIENT_TRUST_ANCHORS` replaces `CLIENT_TRUST_ANCHORS_PEM`: the roots for signers (`signerAnchorsPem`) and for timestamps (`tsaAnchorsPem`), which c2pa-rs 0.92 checks apart. The timestamp roots gain DigiCert's and SSL.com's general ones, so the app records its own timestamps as trusted, and Samsung's, from the C2PA TSA Trust List of 2026-11-25.
