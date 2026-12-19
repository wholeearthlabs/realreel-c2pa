---
"@realreel/c2pa-trust-core": minor
---

New `realreel-web` trusted issuer for uploads signed by the web-signer (`CN=RealReel Web`), and `WEB_UPLOAD_LABEL`, the assertion that carries such an upload's challenge. The new `uploadOnly` flag keeps it out of `findTrustedIssuer`, so the client gate never accepts it as a capture. The `realreel` issuer now matches only the device common names, `RealReel iOS` and `RealReel Android`.
