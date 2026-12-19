---
"@realreel/verifier": patch
"@realreel/web-signer": patch
---

`@sentry/node` 11. Its new defaults that would change our events are off: it would skip a refusal equal to the one before it, add client IPs and request data, and group refusals by call site. Request query strings are no longer sent.
