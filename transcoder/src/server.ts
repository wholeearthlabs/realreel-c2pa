// HTTP/2 without TLS: Cloud Run ends TLS itself and limits an HTTP/1 request to
// 32 MiB. It holds no keys and keeps nothing: each request gets its own folder,
// deleted with the response. src/protocol.ts has the routes.

import { createReadStream, createWriteStream } from "node:fs";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createServer, type Http2Server, type Http2ServerRequest, type Http2ServerResponse } from "node:http2";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { stills, transcode, UnsupportedVideo } from "./ffmpeg.js";
import {
  decodeHeader,
  encodeHeader,
  type Failure,
  type TranscodeRequest,
  type WatermarkProgress,
  type WatermarkRequest,
} from "./protocol.js";
import { loadAssets, type Assets } from "./watermark.js";
import { UnsupportedPhoto, watermarkPhoto } from "./watermark-photo.js";
import { watermarkVideo } from "./watermark-video.js";

export { loadAssets };

// The 64 KB default holds a multi-gigabyte upload to a crawl.
const WINDOW_BYTES = 16 * 1024 * 1024;

const ROUTES = new Set(["POST /transcode", "POST /stills", "POST /watermark-photo", "POST /watermark-video"]);

/** The request and the body's two parts, or a throw for a caller's mistake. */
function readWatermarkRequest(header: unknown, body: Buffer): { request: WatermarkRequest; avatar: Buffer | null; post: Buffer } {
  const request = decodeHeader<WatermarkRequest>(header);
  const { username, label, qrUrl, avatarBytes } = request;
  const valid =
    typeof username === "string" &&
    /^@[\w.-]{1,59}$/.test(username) &&
    (label === null || label === "photo" || label === "video") &&
    (qrUrl === null || (typeof qrUrl === "string" && qrUrl.length <= 2048)) &&
    Number.isInteger(avatarBytes) &&
    avatarBytes >= 0 &&
    avatarBytes < body.length;
  if (!valid) throw new Error("bad watermark request");
  return {
    request,
    avatar: avatarBytes > 0 ? body.subarray(0, avatarBytes) : null,
    post: body.subarray(avatarBytes),
  };
}

function watermarkAssets(assets: Assets | undefined): Assets {
  if (!assets) throw new Error("WATERMARK_ASSETS_DIR is not set");
  return assets;
}

async function handle(req: Http2ServerRequest, res: Http2ServerResponse, assets: Assets | undefined): Promise<void> {
  const route = `${req.method} ${req.url}`;
  if (!ROUTES.has(route)) {
    req.resume();
    res.writeHead(404).end();
    return;
  }
  const dir = await mkdtemp(join(tmpdir(), "transcode-"));
  const gone = new AbortController();
  res.stream.once("close", () => gone.abort());
  try {
    const input = join(dir, "source");
    await pipeline(req, createWriteStream(input), { signal: gone.signal });

    let result: object | undefined;
    let files: string[];
    const sizes = () => Promise.all(files.map(async (f) => (await stat(f)).size));
    if (route === "POST /transcode") {
      const request = decodeHeader<TranscodeRequest>(req.headers["x-request"]);
      const made = await transcode(input, request, dir, gone.signal);
      files = [made.video, made.cover];
      const [videoBytes, coverBytes] = await sizes();
      result = { ...made.result, videoBytes, coverBytes };
    } else if (route === "POST /stills") {
      const made = await stills(input, dir, gone.signal);
      files = [made.sheet];
      const [sheetBytes] = await sizes();
      result = { ...made.result, sheetBytes };
    } else if (route === "POST /watermark-video") {
      const { request, avatar, post } = readWatermarkRequest(req.headers["x-request"], await readFile(input));
      const video = join(dir, "post.mp4");
      await writeFile(video, post);
      const send = (line: WatermarkProgress) => {
        if (gone.signal.aborted) return;
        if (!res.headersSent) res.writeHead(200);
        res.write(`${JSON.stringify(line)}\n`);
      };
      const made = await watermarkVideo(video, avatar, request, watermarkAssets(assets), dir, gone.signal, (progress) =>
        send({ progress }),
      );
      files = [made.video, made.thumbnail];
      const [videoBytes, thumbnailBytes] = (await sizes()) as [number, number];
      send({ result: { ...made.result, videoBytes, thumbnailBytes } });
    } else {
      const { request, avatar, post } = readWatermarkRequest(req.headers["x-request"], await readFile(input));
      const made = await watermarkPhoto(post, avatar, request, watermarkAssets(assets), dir, gone.signal);
      files = [join(dir, "copy.jpg")];
      await writeFile(files[0]!, made.jpeg);
      result = { width: made.width, height: made.height, bytes: made.jpeg.length };
    }
    if (result) res.writeHead(200, { "x-result": encodeHeader(result) });
    for (const file of files) await pipeline(createReadStream(file), res, { end: false });
    res.end();
  } catch (e) {
    if (gone.signal.aborted) return console.log(JSON.stringify({ message: `${route}: the caller left` }));
    const error = e instanceof Error ? e.message : String(e);
    console.error(JSON.stringify({ severity: "ERROR", message: `${route}: ${error}` }));
    if (res.headersSent) return void res.stream.close();
    const failure: Failure = { error: error.slice(0, 1000) };
    res.writeHead(e instanceof UnsupportedVideo || e instanceof UnsupportedPhoto ? 422 : 500, { "x-result": encodeHeader(failure) }).end();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** Without `assets` it draws no watermarks. */
export function buildServer(assets?: Assets): Http2Server {
  const server = createServer(
    { settings: { initialWindowSize: WINDOW_BYTES } },
    (req, res) => {
      // The temp folder couldn't be made or deleted. Unhandled, that would end
      // the process, and with it every other request's encode.
      handle(req, res, assets).catch((e: unknown) => {
        const error = String(e);
        console.error(JSON.stringify({ severity: "ERROR", message: `${req.method} ${req.url}: ${error}` }));
        if (res.headersSent) return;
        req.resume();
        const failure: Failure = { error: error.slice(0, 1000) };
        res.writeHead(500, { "x-result": encodeHeader(failure) }).end();
      });
    },
  );
  server.on("session", (session) => session.setLocalWindowSize(WINDOW_BYTES));
  return server;
}

if (import.meta.main) {
  const port = Number(process.env.PORT ?? 8080);
  const assetsDir = process.env.WATERMARK_ASSETS_DIR;
  const server = buildServer(assetsDir ? await loadAssets(assetsDir) : undefined);
  server.listen(port, () => console.log(JSON.stringify({ message: `listening on ${port}` })));
}
