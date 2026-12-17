---
"@realreel/web-signer": minor
---

New service that signs photo and video uploads made from the RealReel website. `POST /check` runs the capture gate on an original, and `POST /sign` runs the verifier's capture checks too, applies the app's edits and signs the Stage 2 manifest. `POST /check-outline` checks a video without its media data, before it is uploaded. `POST /sign-video` and `POST /video-stills` queue the work that needs the whole video, which a second deployment does, one Cloud Tasks request per video, and writes its result to storage.
