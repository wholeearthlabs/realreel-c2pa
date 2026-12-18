# web-signer

Signs uploads made from the RealReel website. A browser has no hardware-backed
key, so this service makes the upload (Stage 2) manifest instead of the phone.

An original must pass the app's capture gate and the verifier's own checks. The
service then applies the person's edits and signs a manifest that wraps the
original and declares each one. If the capture has no timestamp, the upload adds
one, so the post outlives the camera's certificate.

The service also signs the copies people share of a post, with a visible
watermark, as an edit of the posted file. The [transcoder](../transcoder) makes
the clip of a video and draws the watermark.

```mermaid
flowchart TB
  picked(["Upload from<br/>the website"])
  shared(["Someone shares<br/>or saves a post"])

  picked -->|photo| check["<b>/check</b><br/>capture gate and<br/>verifier's checks"]
  picked -->|video| outline["<b>/check-outline</b><br/>/check without<br/>the media data"]
  check --> sign["<b>/sign</b>"]
  outline --> queue["<b>/sign-video</b>"]
  queue -->|Cloud Tasks| job["<b>/jobs/sign-video</b><br/>(video service)"]
  sign --> again["Check whole file,<br/>ask vendor's OCSP"]
  job --> again
  again --> edit["Apply the edits<br/>(video: transcoder)"]

  shared -->|watermark service| copy["<b>/watermark</b><br/>check token and<br/>post's credentials"]
  copy --> draw["Draw watermark<br/>(transcoder)"]

  edit --> manifest["<b>Sign manifest</b><br/>wraps the source,<br/>declares the edits"]
  draw --> manifest
  keys["Cloud KMS key,<br/>CA certificate,<br/>timestamp"] -.-> manifest

  manifest -->|upload| media["Store the file,<br/>verified at posting"]
  manifest -->|shared copy| person["Send them the<br/>watermarked copy"]
  draw -.->|"can't be signed"| person
```

| Route                          | Does                                                   |
| ------------------------------ | ------------------------------------------------------ |
| `/check`, `/sign`              | Check a photo, and sign it                             |
| `/check-outline`               | Check a video without its media data, before an upload |
| `/sign-video`, `/video-stills` | Queue work on a whole video, which is checked again    |
| `/jobs/…`                      | Do the queued work and store the result as a JSON file |
| `/watermark`                   | Make a post's shared copy, for the watermark service   |

Request shapes are in [`src/server.ts`](./src/server.ts) and
[`src/video-jobs.ts`](./src/video-jobs.ts), settings in
[`src/config.ts`](./src/config.ts).

## Deploy

One image, two Cloud Run services, and a Cloud Tasks queue with
`--max-attempts=5 --min-backoff=10s`:

- `SIGNER_ROLE=main`: about 500 MB of memory per concurrent request.
- `SIGNER_ROLE=video`: private, one request at a time, a 15 minute timeout, and a
  disk at `TMPDIR` for the original and its clip. Deploy with
  `--no-allow-unauthenticated --invoker-iam-check --ingress=internal`.

Both sign with a Cloud KMS key version (`SIGNING_KMS_KEY`, `EC_SIGN_P256_SHA256`)
and get its certificate from the [CA issuer](../ca/issuer) (`SIGNING_CA_URL`), at
startup and again to renew it. Their service account may sign with the key and
read its public key, and has `roles/run.invoker` on the transcoder, which is
deployed with `--no-allow-unauthenticated`.

Set `NETWORK_REVOCATION=true` on both, as on the verifier. They then ask the
camera vendor's OCSP responder about each Pixel or ProofMode capture before
signing. Neither starts in production without an explicit `true` or `false`.

The watermark service calls `/watermark` on the main service with a secret of its
own (`WATERMARK_SIGNER_SECRET`), and each request carries a token that
`get-watermark-token` sealed with `WATERMARK_HMAC`.

## Run it

```bash
make web-signer-dev          # port 8790, every route, with a throwaway certificate
npm run test:web-signer      # signs and verifies uploads, offline
```

Locally, network revocation is off. To test it, set `NETWORK_REVOCATION=true`
when you start the signer and the verifier.

Needs `openssl`, `ffmpeg`, ImageMagick and libjpeg-turbo's tools.
