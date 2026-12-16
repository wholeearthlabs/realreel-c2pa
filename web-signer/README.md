# web-signer

Signs uploads made from the RealReel website. A browser has no hardware-backed
key, so this service makes the upload (Stage 2) manifest instead of the phone.

A photo must first pass the same capture gate as in the app and the verifier's
own checks of the capture: an unedited original from a trusted camera. The
service then applies the app's edits (rotate, mirror, resize, JPEG, location
choice) and signs a manifest that wraps the original and declares each edit.
HDR gain maps and the color profile are kept.

| Route         | Does                                                                           |
| ------------- | ------------------------------------------------------------------------------ |
| `POST /check` | Reads an original from storage and says whether it can be posted               |
| `POST /sign`  | Checks it again, makes and signs the upload, and stores it at the given URL    |

Both need the bearer secret. [`src/server.ts`](./src/server.ts) has the request
and response shapes, and [`src/config.ts`](./src/config.ts) the environment.
Allow about 500 MB of memory per concurrent request: a 100 MP HDR photo is
decoded at full size.

## Run it

```bash
make web-signer-dev          # port 8790, with a throwaway certificate
npm run test:web-signer      # signs and verifies photos, offline
```

Both use `openssl`. Nothing outside the local machine trusts the certificate
they make.
