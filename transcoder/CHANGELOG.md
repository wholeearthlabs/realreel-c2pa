# @realreel/transcoder

## 0.1.0

### Minor Changes

- [#145](https://github.com/wholeearthlabs/realreel-c2pa/pull/145) [`4c79d4e`](https://github.com/wholeearthlabs/realreel-c2pa/commit/4c79d4e4b86cb692cabdbd20361537ee44929e31) Thanks [@boojamya](https://github.com/boojamya)! - New service that runs FFmpeg for the web-signer: the clip and cover frame of a video upload, and stills of a video a browser can't play. It also draws the RealReel watermark on a shared photo or video and keeps everything else about the file: its metadata, sound and HDR. The font and images it draws are not included; `WATERMARK_ASSETS_DIR` names their folder.

### Patch Changes

- [#158](https://github.com/wholeearthlabs/realreel-c2pa/pull/158) [`7caecba`](https://github.com/wholeearthlabs/realreel-c2pa/commit/7caecba4e6b2f043a8af59b80baa558ab92e0635) Thanks [@boojamya](https://github.com/boojamya)! - The images no longer include npm, which they don't run.

- [#155](https://github.com/wholeearthlabs/realreel-c2pa/pull/155) [`4bdbc6e`](https://github.com/wholeearthlabs/realreel-c2pa/commit/4bdbc6e8cc803a78d3a788dd226e7ff1e6734bdb) Thanks [@boojamya](https://github.com/boojamya)! - Runs on Node 26, the current LTS, which is now the minimum version.
