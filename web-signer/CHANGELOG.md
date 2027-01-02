# @realreel/web-signer

## 0.2.0

### Minor Changes

- [#170](https://github.com/wholeearthlabs/realreel-c2pa/pull/170) [`808a5bf`](https://github.com/wholeearthlabs/realreel-c2pa/commit/808a5bf10695ab91371e7805b6f5374b0a69908c) Thanks [@boojamya](https://github.com/boojamya)! - `OUTPUT_BUCKETS` names the storage buckets a signed upload may be written to, separated by commas. The default is `media`, as before.

### Patch Changes

- Updated dependencies [[`23c1123`](https://github.com/wholeearthlabs/realreel-c2pa/commit/23c11239c6a8639aefd2c570c13cea33d53b9677)]:
  - @realreel/verifier@0.17.0

## 0.1.0

### Minor Changes

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`6a5b7c0`](https://github.com/wholeearthlabs/realreel-c2pa/commit/6a5b7c025687e0a8bcb8cb37a765bc441924d21d) Thanks [@boojamya](https://github.com/boojamya)! - New service that signs photo and video uploads made from the RealReel website. `POST /check` runs the capture gate on an original, and `POST /sign` runs the verifier's capture checks too, applies the app's edits and signs the Stage 2 manifest, which also timestamps a capture that has no timestamp. `POST /check-outline` checks a video without its media data, before it is uploaded. `POST /sign-video` and `POST /video-stills` queue the work that needs the whole video, which a second deployment does, one Cloud Tasks request per video, and writes its result to storage. `POST /watermark` makes the copy of a post that people share, a photo or a video with a visible watermark, and signs it as an edit of the post. It can answer with its progress, and stops the work when the last person waiting for a copy leaves.

### Patch Changes

- [#158](https://github.com/wholeearthlabs/realreel-c2pa/pull/158) [`7caecba`](https://github.com/wholeearthlabs/realreel-c2pa/commit/7caecba4e6b2f043a8af59b80baa558ab92e0635) Thanks [@boojamya](https://github.com/boojamya)! - The images no longer include npm, which they don't run.

- [#155](https://github.com/wholeearthlabs/realreel-c2pa/pull/155) [`4bdbc6e`](https://github.com/wholeearthlabs/realreel-c2pa/commit/4bdbc6e8cc803a78d3a788dd226e7ff1e6734bdb) Thanks [@boojamya](https://github.com/boojamya)! - Runs on Node 26, the current LTS, which is now the minimum version.

- [#157](https://github.com/wholeearthlabs/realreel-c2pa/pull/157) [`6b617c7`](https://github.com/wholeearthlabs/realreel-c2pa/commit/6b617c7602ddbe4e1210c16eb778c6097cec55ec) Thanks [@boojamya](https://github.com/boojamya)! - Runtime dependency updates: `fastify` 5.12.10, a security release, with `fast-uri` 3.1.9 and 4.2.4, and the verifier's `google-auth-library` 11.4.1.

- [#156](https://github.com/wholeearthlabs/realreel-c2pa/pull/156) [`0923b27`](https://github.com/wholeearthlabs/realreel-c2pa/commit/0923b27448bc4a18be21ff8b1750f213b8b090be) Thanks [@boojamya](https://github.com/boojamya)! - `@sentry/node` 11. Its new defaults that would change our events are off: it would skip a refusal equal to the one before it, add client IPs and request data, and group refusals by call site. Request query strings are no longer sent.

- [#153](https://github.com/wholeearthlabs/realreel-c2pa/pull/153) [`0be9f4d`](https://github.com/wholeearthlabs/realreel-c2pa/commit/0be9f4ded9c218b5c1721ad19ef3097f71c995f7) Thanks [@boojamya](https://github.com/boojamya)! - The saved manifest records which manifests an upload or an Update Manifest timestamped. The timestamp tokens are still left out.

- [#159](https://github.com/wholeearthlabs/realreel-c2pa/pull/159) [`8f304d1`](https://github.com/wholeearthlabs/realreel-c2pa/commit/8f304d14a86dd3f9ffc57b73fa1cde5e1e3bf01e) Thanks [@boojamya](https://github.com/boojamya)! - The watermark token's HMAC covers its fields as a JSON array.

- [#158](https://github.com/wholeearthlabs/realreel-c2pa/pull/158) [`e6fa867`](https://github.com/wholeearthlabs/realreel-c2pa/commit/e6fa867573378a0f1ff49680313128fdd50a0065) Thanks [@boojamya](https://github.com/boojamya)! - Node opens only TLS 1.3 connections.
- Updated dependencies [[`7caecba`](https://github.com/wholeearthlabs/realreel-c2pa/commit/7caecba4e6b2f043a8af59b80baa558ab92e0635), [`4bdbc6e`](https://github.com/wholeearthlabs/realreel-c2pa/commit/4bdbc6e8cc803a78d3a788dd226e7ff1e6734bdb), [`72625ad`](https://github.com/wholeearthlabs/realreel-c2pa/commit/72625ada0562e1442984a0c0943ca7ec9436af9f), [`6b617c7`](https://github.com/wholeearthlabs/realreel-c2pa/commit/6b617c7602ddbe4e1210c16eb778c6097cec55ec), [`0923b27`](https://github.com/wholeearthlabs/realreel-c2pa/commit/0923b27448bc4a18be21ff8b1750f213b8b090be), [`729a017`](https://github.com/wholeearthlabs/realreel-c2pa/commit/729a01757ff0b7b58919353f71dc9d5bef1042d4), [`1f8c9e6`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1f8c9e6e609b82d99db149c12b060107fc83a679), [`4c79d4e`](https://github.com/wholeearthlabs/realreel-c2pa/commit/4c79d4e4b86cb692cabdbd20361537ee44929e31), [`41a5142`](https://github.com/wholeearthlabs/realreel-c2pa/commit/41a51424b1e15cbb4c82ba2d412fb14803cf9a13), [`9eb4a4b`](https://github.com/wholeearthlabs/realreel-c2pa/commit/9eb4a4b265e5399879cdc8310f23709d5a721f4c), [`1f8c9e6`](https://github.com/wholeearthlabs/realreel-c2pa/commit/1f8c9e6e609b82d99db149c12b060107fc83a679), [`72478ed`](https://github.com/wholeearthlabs/realreel-c2pa/commit/72478edee03e1588752198ca9734c5733052f629), [`096cb13`](https://github.com/wholeearthlabs/realreel-c2pa/commit/096cb130c57db44a3b684eebaca43ec68ed6f061), [`746e391`](https://github.com/wholeearthlabs/realreel-c2pa/commit/746e391b5d0c0be1776adf7522d3841d6be528f3), [`0be9f4d`](https://github.com/wholeearthlabs/realreel-c2pa/commit/0be9f4ded9c218b5c1721ad19ef3097f71c995f7), [`7923a66`](https://github.com/wholeearthlabs/realreel-c2pa/commit/7923a660964ffce1c8a5c6a58332babff1af69dd), [`41a5142`](https://github.com/wholeearthlabs/realreel-c2pa/commit/41a51424b1e15cbb4c82ba2d412fb14803cf9a13), [`beeec60`](https://github.com/wholeearthlabs/realreel-c2pa/commit/beeec60ff40ac9086a665e89f691dac16413efcb), [`ee6235c`](https://github.com/wholeearthlabs/realreel-c2pa/commit/ee6235cc5e893e06c2c80a010070b2014c5d744a)]:
  - @realreel/transcoder@0.1.0
  - @realreel/verifier@0.16.0
  - @realreel/c2pa-trust-core@0.12.0
