// The boxes of an MP4 or MOV file.

export interface Box {
  type: string;
  /** The whole box, header included. */
  bytes: Buffer;
  body: Buffer;
}

/** The boxes in `parent`, up to the first that is malformed. */
export function boxes(parent: Buffer): Box[] {
  const found: Box[] = [];
  for (let at = 0; at + 8 <= parent.length; ) {
    let size = parent.readUInt32BE(at);
    let header = 8;
    if (size === 1 && at + 16 <= parent.length) {
      size = Number(parent.readBigUInt64BE(at + 8));
      header = 16;
    } else if (size === 0) size = parent.length - at;
    if (size < header || at + size > parent.length) break;
    const bytes = parent.subarray(at, at + size);
    found.push({ type: parent.toString("latin1", at + 4, at + 8), bytes, body: bytes.subarray(header) });
    at += size;
  }
  return found;
}

export const child = (parent: Buffer, type: string): Buffer | undefined =>
  boxes(parent).find((b) => b.type === type)?.body;

/** "vide" or "soun", for a `trak` box. */
export const trackKind = (trak: Buffer): string | undefined =>
  child(child(trak, "mdia") ?? Buffer.alloc(0), "hdlr")?.toString("latin1", 8, 12);
