---
"@realreel/verifier": minor
---

`/verify` returns a video's `cover`: the JPEG its signed manifest carries as the claim thumbnail, as base64, or null. The video probe reads only the one local file, as MP4, and the download keeps a time limit until its last byte. A video that can't be read to check it for a location is refused as retryable (`VERIFIER_UNAVAILABLE`), unless its manifest shares the coordinates.
