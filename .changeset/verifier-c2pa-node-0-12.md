---
"@realreel/verifier": minor
---

`@contentauth/c2pa-node` 0.12.4 (c2pa-rs 0.92.4). Files get the same verdicts as on 0.9.10. The engine now checks a signer against the camera and RealReel roots alone, so a timestamp authority's root no longer vouches for one, and accepts an OCSP answer only from the CA that issued the certificate or a responder that CA issued. Binary values in the stored manifest JSON are written as `b64'…'`. `buildVerifierSettings` returns c2pa-node settings, to pass to a `Context`, instead of a JSON string. `withOcspTimeout` and the exported EKU list are gone: the engine limits each request to 10 seconds and accepts the same EKUs by default. The conformance harness needs c2patool 0.29.
