// HTTP/2 without TLS: Cloud Run ends TLS itself and limits an HTTP/1 request to
// 32 MiB. It holds no keys and keeps nothing: each request gets its own folder,
// deleted with the response. src/protocol.ts has the routes.

import { createReadStream, createWriteStream } from "node:fs";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { createServer, type Http2Server, type Http2ServerRequest, type Http2ServerResponse } from "node:http2";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pipeline } from "node:stream/promises";
import { stills, transcode, UnsupportedVideo } from "./ffmpeg.js";
import { decodeHeader, encodeHeader, type Failure, type TranscodeRequest } from "./protocol.js";

// The 64 KB default holds a multi-gigabyte upload to a crawl.
const WINDOW_BYTES = 16 * 1024 * 1024;

async function handle(req: Http2ServerRequest, res: Http2ServerResponse): Promise<void> {
  const route = `${req.method} ${req.url}`;
  if (route !== "POST /transcode" && route !== "POST /stills") {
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

    let result: object;
    let files: string[];
    const sizes = () => Promise.all(files.map(async (f) => (await stat(f)).size));
    if (route === "POST /transcode") {
      const request = decodeHeader<TranscodeRequest>(req.headers["x-request"]);
      const made = await transcode(input, request, dir, gone.signal);
      files = [made.video, made.cover];
      const [videoBytes, coverBytes] = await sizes();
      result = { ...made.result, videoBytes, coverBytes };
    } else {
      const made = await stills(input, dir, gone.signal);
      files = [made.sheet];
      const [sheetBytes] = await sizes();
      result = { ...made.result, sheetBytes };
    }
    res.writeHead(200, { "x-result": encodeHeader(result) });
    for (const file of files) await pipeline(createReadStream(file), res, { end: false });
    res.end();
  } catch (e) {
    if (gone.signal.aborted) return;
    const error = e instanceof Error ? e.message : String(e);
    console.error(JSON.stringify({ severity: "ERROR", message: `${route}: ${error}` }));
    if (res.headersSent) return void res.stream.close();
    const failure: Failure = { error: error.slice(0, 1000) };
    res.writeHead(e instanceof UnsupportedVideo ? 422 : 500, { "x-result": encodeHeader(failure) }).end();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

export function buildServer(): Http2Server {
  const server = createServer(
    { settings: { initialWindowSize: WINDOW_BYTES } },
    (req, res) => void handle(req, res),
  );
  server.on("session", (session) => session.setLocalWindowSize(WINDOW_BYTES));
  return server;
}

if (import.meta.main) {
  const port = Number(process.env.PORT ?? 8080);
  buildServer().listen(port, () => console.log(JSON.stringify({ message: `listening on ${port}` })));
}
