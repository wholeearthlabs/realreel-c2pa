---
"@realreel/verifier": patch
---

Trust roots for signers and for timestamps load as separate c2pa-rs anchors, which c2pa-rs 0.91.9 and later needs to trust any timestamp. Verdicts on the current engine don't change. The C2PA TSA Trust List gains Samsung's root.
