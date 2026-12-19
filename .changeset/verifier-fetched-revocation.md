---
"@realreel/verifier": patch
---

The revocation check on third-party captures tells a fetched OCSP answer from one the file carries by comparing the offline and online reads, instead of by a label that c2pa-rs 0.92 removes. A capture that carries its own answer, stapled or in a certificate-status assertion, is refused.
