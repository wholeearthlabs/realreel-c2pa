# Attestation test fixtures

Real attestation request bodies, captured from real devices during enrollment, in
the shape `register-signing-key` accepts. They are safe to publish: each one's
challenge was used up at enrollment and its `keyId` is already registered, so none
can be replayed.

- `ios_production.json`: an iPhone running a production-attested build.
- `android_strongbox.json`: a phone with StrongBox.
- `android_tee.json`: a phone without StrongBox. **Not captured yet**; its tests skip
  until it is.
- `android_attestation_status_excerpt.json`: seven entries copied verbatim from
  `https://android.googleapis.com/attestation/status` on 2026-09-23. Three serials
  are in decimal, three in hex, and one is a `SOFTWARE_FLAW`.
- `sample_csr.pem`: a synthetic P-256 CSR (`CN=RealReel-Test-CSR`), made with
  `step certificate create --csr --kty EC --crv P-256`. Its private key was
  discarded.

To capture another, log the body the app posts to `register-signing-key` while
enrolling a real device.
