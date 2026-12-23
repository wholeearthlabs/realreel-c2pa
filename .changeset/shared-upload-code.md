---
"@realreel/c2pa-trust-core": minor
---

New `./upload` entry point with the code every uploader shares, so each one gates a capture and declares an upload the same way: `evaluateCaptureForUpload` (the preflight gate), the location selectors, `orientationAction`, `HUMAN_EDITS` (the `digitalSourceType` of a rotation, mirror or trim), the JPEG metadata inventory and diff, and the post-2016 EXIF tag table. The EXIF helpers take piexifjs's `TAGS` table as an argument, so the package stays dependency-free.
