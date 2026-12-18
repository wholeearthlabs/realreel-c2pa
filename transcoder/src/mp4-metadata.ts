// Carries an MP4's own metadata over to a re-encoded copy, byte for byte.
// FFmpeg can't: it rewrites the tags it knows under other names, loses the rest
// (a phone's `©xyz` location, `date`) and adds its own.

import { boxes, child, trackKind } from "./mp4-boxes.js";

const isMetadata = ({ type }: { type: string }) => type === "udta" || type === "meta";

const metadataOf = (parent: Buffer): Buffer[] => boxes(parent).filter(isMetadata).map((b) => b.bytes);

function box(type: string, content: Buffer[]): Buffer {
  const header = Buffer.alloc(8);
  header.writeUInt32BE(8 + content.reduce((size, { length }) => size + length, 0), 0);
  header.write(type, 4, "latin1");
  return Buffer.concat([header, ...content]);
}

const sampleTable = (trak: Buffer): Buffer =>
  ["mdia", "minf", "stbl"].reduce((parent, name) => child(parent, name) ?? Buffer.alloc(0), trak);

const MAC_EPOCH_SECONDS = 2_082_844_800;

/** Dates the copy now. FFmpeg gives it the capture's date, as it does the date
 * of creation, which stays. */
function setModified(moov: Buffer): void {
  const now = Math.floor(Date.now() / 1000) + MAC_EPOCH_SECONDS;
  const tracks = boxes(moov).filter(({ type }) => type === "trak");
  const headers = tracks.flatMap(({ body }) => [child(body, "tkhd"), child(child(body, "mdia")!, "mdhd")]);
  for (const header of [child(moov, "mvhd"), ...headers]) {
    // Version 1 has 64-bit dates.
    if (header?.[0] === 1) header.writeBigUInt64BE(BigInt(now), 12);
    else header?.writeUInt32BE(now, 8);
  }
}

/** Moves where a `moov` body says each chunk of media is. */
function shiftChunks(moov: Buffer, by: number): void {
  for (const { type, body: trak } of boxes(moov)) {
    if (type !== "trak") continue;
    for (const { type, body } of boxes(sampleTable(trak))) {
      if (type !== "stco" && type !== "co64") continue;
      for (let i = 0, count = body.readUInt32BE(4); i < count; i++) {
        if (type === "stco") body.writeUInt32BE(body.readUInt32BE(8 + i * 4) + by, 8 + i * 4);
        else body.writeBigUInt64BE(body.readBigUInt64BE(8 + i * 8) + BigInt(by), 8 + i * 8);
      }
    }
  }
}

/** `copy` with the metadata of `post`, the movie's and each track's, in place of
 * its own. Its `moov` must come before its media. */
export function withMetadataOf(post: Buffer, copy: Buffer): Buffer {
  const source = child(post, "moov");
  const file = boxes(copy);
  const at = file.findIndex(({ type }) => type === "moov");
  if (!source || at < 0 || file.findIndex(({ type }) => type === "mdat") < at) {
    throw new Error("no movie header before the media");
  }
  const tracks = boxes(source).filter(({ type }) => type === "trak");
  const old = file[at]!;
  const moov = box("moov", [
    ...boxes(old.body)
      .filter((b) => !isMetadata(b))
      .map(({ type, bytes, body }) => {
        if (type !== "trak") return bytes;
        // FFmpeg writes its name as the `compressorname` of the video format.
        if (trackKind(body) === "vide") child(sampleTable(body), "stsd")?.fill(0, 58, 90);
        const same = tracks.find((t) => trackKind(t.body) === trackKind(body));
        const own = boxes(body).filter((b) => !isMetadata(b));
        return box("trak", [...own.map((b) => b.bytes), ...(same ? metadataOf(same.body) : [])]);
      }),
    ...metadataOf(source),
  ]);
  setModified(moov.subarray(8));
  shiftChunks(moov.subarray(8), moov.length - old.bytes.length);
  return Buffer.concat([...file.slice(0, at).map((b) => b.bytes), moov, ...file.slice(at + 1).map((b) => b.bytes)]);
}
