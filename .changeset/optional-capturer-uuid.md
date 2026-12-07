---
"@realreel/photo-attest": minor
---

`signC2PACapture`'s `capturerUuid` is now optional. When a caller leaves it out, both signers write the `org.realreel.capture` assertion without a `capturerUuid` field and the rest of the assertion is unchanged, so an app can let its users choose whether their account id goes into a capture. An empty string or a non-string value is still rejected with `INVALID_CAPTURE_CONTEXT`.
