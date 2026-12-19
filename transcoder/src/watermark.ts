// The RealReel watermark drawn on a shared copy: the badge bottom-left, on a
// labeled post the label chip top-left, and, when asked, the QR tile
// bottom-right. watermark-photo.ts puts it on a photo, watermark-video.ts on a
// video.
//
// Badge, left to right: the avatar inset in the left cap, @username (one line,
// baseline-placed), a hairline divider, and the RealReel logo (icon and
// wordmark) in the right cap. A post labeled "Photo of a photo" also gets an
// amber chip top-left: a warning icon and the label. Everything but the text is
// pre-rendered with ImageMagick; FFmpeg overlays it and draws the text with
// `drawtext textfile=`.
//
// The font and images are not in this repository (the font's license forbids
// it). WATERMARK_ASSETS_DIR names the folder that holds them, at the paths in
// loadAssets.

import { execFile } from "node:child_process";
import { copyFile, mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import QRCode from "qrcode";
import type { WatermarkRequest } from "./protocol.js";

const run = promisify(execFile);

export interface Assets {
  font: string;
  logo: string;
  labelIcon: string;
}

/** Copies them to the temp folder, because Cloud Run fetches a mounted secret
 * again at each read. Each has its own folder, because it mounts one secret in
 * each. Throws when one is missing. */
export async function loadAssets(dir: string): Promise<Assets> {
  const copies = await mkdtemp(join(tmpdir(), "assets-"));
  const copy = async (path: string, name: string) => {
    await copyFile(join(dir, path), join(copies, name));
    return join(copies, name);
  };
  return {
    font: await copy("font/Satoshi-Bold.otf", "font.otf"),
    // 1200 x 286.
    logo: await copy("logo/logo-on-dark.png", "logo.png"),
    labelIcon: await copy("label/label-warning.png", "label.png"),
  };
}

const LOGO_ASPECT = 1200 / 286;

// Brand colors. Ink #0F1014, Paper #F4F0E8.
const PANEL_FILL = "rgba(15,16,20,0.8)";
const DIVIDER_FILL = "rgba(244,240,232,0.22)";
const TEXT_COLOR = "0xF4F0E8";
const QR_DARK = "#0F1014FF";
const QR_LIGHT = "#F4F0E8FF";
// The label chip, as the embed's .rr-mod-label: amber on a dark amber fill.
const CHIP_FILL = "rgba(64,48,2,0.78)";
const LABEL_COLOR = "0xFFD66E";

// Satoshi's cap height as a fraction of the font size. Centers the text block
// optically (cap top to baseline) whatever letters a handle has.
const CAP_HEIGHT = 0.7;

/** Bounds ImageMagick's work on the avatar, an upload nobody has checked. */
const IM_LIMITS = ["-limit", "width", "8192", "-limit", "height", "8192", "-limit", "area", "64MP"];

/** The chip's wording, as the app's labelChipText. */
const labelText = (label: "photo" | "video") =>
  label === "video" ? "Video of a video" : "Photo of a photo";

// ---------------------------------------------------------------------------
// Pre-rendered parts (ImageMagick)
// ---------------------------------------------------------------------------

/** Args that cut the current image (size x size) to `shape`, a -draw primitive. */
const cutTo = (size: number, shape: string) => [
  "(", "-size", `${size}x${size}`, "xc:none", "-fill", "white", "-draw", shape, ")",
  "-alpha", "set", "-compose", "DstIn", "-composite",
];

const circle = (size: number) => {
  const r = Math.floor(size / 2);
  return `circle ${r},${r} ${r},0`;
};

async function measureTextWidth(text: string, font: string, size: number, signal: AbortSignal): Promise<number> {
  // A leading @ makes ImageMagick read the text from a file of that name.
  const literal = text.replace(/^@/, "\\@");
  const { stdout } = await run(
    "convert",
    ["-background", "none", "-font", font, "-pointsize", String(size), `label:${literal}`, "-format", "%w", "info:"],
    { signal },
  );
  return Math.ceil(Number(stdout.trim()));
}

/** The format the avatar's bytes claim, so ImageMagick uses that decoder alone. */
export function avatarFormat(bytes: Buffer): "jpeg" | "png" | "webp" | null {
  if (bytes.length > 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "jpeg";
  if (bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return "png";
  if (bytes.toString("latin1", 0, 4) === "RIFF" && bytes.toString("latin1", 8, 12) === "WEBP") return "webp";
  return null;
}

async function renderCircularAvatar(
  src: { path: string; format: "jpeg" | "png" | "webp" },
  size: number,
  out: string,
  signal: AbortSignal,
): Promise<void> {
  await run(
    "convert",
    [
      ...IM_LIMITS,
      `${src.format}:${src.path}[0]`,
      "-auto-orient",
      "-resize", `${size}x${size}^`,
      "-gravity", "center", "-extent", `${size}x${size}`,
      ...cutTo(size, circle(size)),
      `png:${out}`,
    ],
    { signal },
  );
}

// Pastel by initial, as the app's AvatarFallback.
const PASTEL_COLORS: Record<string, string> = {
  a: "#FFB5B5", b: "#B5D8FF", c: "#B5FFB5", d: "#FFD4B5", e: "#D4B5FF",
  f: "#B5FFE0", g: "#FFB5D4", h: "#B5E8FF", i: "#E8FFB5", j: "#FFB5E8",
  k: "#B5FFFF", l: "#FFE8B5", m: "#E0B5FF", n: "#B5FFD4", o: "#FFCCB5",
  p: "#CCB5FF", q: "#B5FFCC", r: "#FFB5CC", s: "#B5CCFF", t: "#CCFFB5",
  u: "#FFD0E0", v: "#D0E0FF", w: "#D0FFE0", x: "#FFE0D0", y: "#E0D0FF",
  z: "#E0FFD0", "0": "#F0E6D3", "1": "#D3E6F0", "2": "#E6F0D3", "3": "#F0D3E6",
  "4": "#D3F0E6", "5": "#E6D3F0", "6": "#F0E0C8", "7": "#C8E0F0", "8": "#E0F0C8",
  "9": "#F0C8E0", _: "#E8E8E8",
};

async function renderInitialAvatar(
  username: string,
  size: number,
  font: string,
  out: string,
  signal: AbortSignal,
): Promise<void> {
  const initial = (username.replace(/^@/, "").charAt(0) || "?").toUpperCase();
  const color = PASTEL_COLORS[initial.toLowerCase()] ?? "#D4D4D4";
  await run(
    "convert",
    [
      "-size", `${size}x${size}`, `xc:${color}`,
      ...cutTo(size, circle(size)),
      "-font", font,
      "-pointsize", String(Math.floor(size * 0.55)),
      "-fill", "#333333",
      "-gravity", "center",
      "-annotate", "+0+0", initial,
      `png:${out}`,
    ],
    { signal },
  );
}

/** The badge minus its text: Ink capsule, inset avatar, divider, logo. */
async function renderBadge(layout: Layout, avatar: string, logo: string, out: string, signal: AbortSignal): Promise<void> {
  const { boxW, boxH, cornerR, inset, divider, logo: at } = layout;
  await run(
    "convert",
    [
      "-size", `${boxW}x${boxH}`, "xc:none",
      "-fill", PANEL_FILL,
      "-draw", `roundrectangle 0,0 ${boxW - 1},${boxH - 1} ${cornerR},${cornerR}`,
      "-fill", DIVIDER_FILL,
      "-draw", `rectangle ${divider.x},${divider.y} ${divider.x + divider.w - 1},${divider.y + divider.h - 1}`,
      avatar, "-geometry", `+${inset}+${inset}`, "-composite",
      "(", logo, "-resize", `${at.w}x${at.h}!`, ")",
      "-geometry", `+${at.x}+${at.y}`, "-composite",
      `png:${out}`,
    ],
    { signal },
  );
}

/** The label chip minus its text: the amber capsule and the warning icon. */
async function renderChip({ w, h, icon }: ChipLayout, iconPath: string, out: string, signal: AbortSignal): Promise<void> {
  const r = Math.floor(h / 2);
  await run(
    "convert",
    [
      "-size", `${w}x${h}`, "xc:none",
      "-fill", CHIP_FILL,
      "-draw", `roundrectangle 0,0 ${w - 1},${h - 1} ${r},${r}`,
      "(", iconPath, "-resize", `${icon.size}x${icon.size}`, ")",
      "-geometry", `+${icon.x}+${icon.y}`, "-composite",
      `png:${out}`,
    ],
    { signal },
  );
}

/** Ink modules on a Paper tile. The two-module quiet zone is wider than the
 * cut the corner radius makes, so the finder patterns stay whole. */
async function renderQrTile(url: string, size: number, out: string, signal: AbortSignal): Promise<void> {
  const raw = `${out}.raw.png`;
  await QRCode.toFile(raw, url, {
    type: "png",
    width: size,
    margin: 2,
    color: { dark: QR_DARK, light: QR_LIGHT },
    errorCorrectionLevel: "M",
  });
  const r = Math.round(size * 0.1);
  await run("convert", [raw, ...cutTo(size, `roundrectangle 0,0 ${size - 1},${size - 1} ${r},${r}`), `png:${out}`], {
    signal,
  });
}

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

const even = (v: number) => Math.floor((v + 1) / 2) * 2;

interface Sizes {
  minDim: number;
  pad: number;
  boxH: number;
  userFont: number;
  chipFont: number;
  qrSize: number;
}

/** Everything scales with the media's shorter side. */
function computeSizes(width: number, height: number): Sizes {
  const minDim = Math.min(width, height);
  const boxH = even(Math.floor(minDim * 0.085));
  return {
    minDim,
    pad: even(Math.floor(minDim * 0.03)),
    boxH,
    userFont: Math.round(boxH * 0.38),
    chipFont: Math.round(minDim * 0.024),
    qrSize: even(Math.floor(minDim * 0.15)),
  };
}

interface ChipLayout {
  x: number;
  y: number;
  w: number;
  h: number;
  font: number;
  icon: { x: number; y: number; size: number };
  textX: number;
  baseline: number;
}

/** Top-left, in the embed's .rr-mod-label proportions (hundredths of minDim):
 * 6.6 tall, 2.2 side padding, a 3 icon, a 1.2 gap and 2.4 Bold text. */
function computeChipLayout({ minDim, pad, chipFont }: Sizes, labelTextW: number): ChipLayout {
  const h = even(Math.round(minDim * 0.066));
  const padX = Math.round(minDim * 0.022);
  const icon = Math.round(minDim * 0.03);
  const gap = Math.round(minDim * 0.012);
  const textLX = padX + icon + gap;
  return {
    x: pad,
    y: pad,
    h,
    w: even(textLX + labelTextW + padX),
    font: chipFont,
    icon: { x: padX, y: Math.round((h - icon) / 2), size: icon },
    // Absolute positions for drawtext; y is the baseline.
    textX: pad + textLX,
    baseline: pad + Math.round((h + chipFont * CAP_HEIGHT) / 2),
  };
}

interface Layout {
  boxW: number;
  boxH: number;
  cornerR: number;
  inset: number;
  avatarSize: number;
  userFont: number;
  pillX: number;
  pillY: number;
  divider: { x: number; y: number; w: number; h: number };
  logo: { x: number; y: number; w: number; h: number };
  textX: number;
  userBaseline: number;
  qr: { x: number; y: number; size: number };
}

/** The badge around the measured username, and the QR tile. */
function computeLayout(
  { pad, boxH, userFont, qrSize }: Sizes,
  { width, height, userTextW }: { width: number; height: number; userTextW: number },
): Layout {
  const inset = Math.round(boxH * 0.11);
  const avatarSize = boxH - 2 * inset;
  const textGap = Math.round(boxH * 0.16);
  const logoH = Math.round(boxH * 0.5);
  const logoW = Math.round(logoH * LOGO_ASPECT);
  // The gap on each side of the divider, and the logo's margin in the right cap.
  const gap = Math.round(boxH * 0.25);
  const dividerW = Math.max(2, Math.round(boxH * 0.018));
  const dividerH = Math.round(boxH * 0.46);

  const textLX = inset + avatarSize + textGap;
  const dividerLX = textLX + userTextW + gap;
  const boxW = even(dividerLX + dividerW + gap + logoW + gap);

  // pad, boxH, qrSize and the media size are all even, so every overlay lands
  // on the chroma grid for 4:2:0 video.
  const pillX = pad;
  const pillY = height - pad - boxH;
  return {
    boxW,
    boxH,
    cornerR: Math.floor(boxH / 2),
    inset,
    avatarSize,
    userFont,
    pillX,
    pillY,
    divider: { x: dividerLX, y: Math.round((boxH - dividerH) / 2), w: dividerW, h: dividerH },
    logo: { x: boxW - gap - logoW, y: Math.round((boxH - logoH) / 2), w: logoW, h: logoH },
    textX: pillX + textLX,
    userBaseline: pillY + Math.round((boxH + userFont * CAP_HEIGHT) / 2),
    qr: { x: width - pad - qrSize, y: height - pad - qrSize, size: qrSize },
  };
}

// ---------------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------------

export interface Overlay {
  /** FFmpeg inputs after the media, in order: the badge, then the chip and
   * the QR tile when drawn. */
  inputs: string[];
  /** Reads [0:v] and writes [vout]. */
  filterGraph: string;
}

/**
 * Renders the parts and builds the filter graph that draws them on media of
 * this size. `avatar` is the avatar's bytes, or null for the pastel initial;
 * one ImageMagick can't draw, or that isn't a JPEG, PNG or WebP, also gets the
 * initial.
 */
export async function prepareOverlay(
  { username, label, qrUrl }: Omit<WatermarkRequest, "avatarBytes">,
  avatar: Buffer | null,
  { width, height }: { width: number; height: number },
  assets: Assets,
  dir: string,
  signal: AbortSignal,
): Promise<Overlay> {
  const sizes = computeSizes(width, height);
  const [userTextW, labelTextW] = await Promise.all([
    measureTextWidth(username, assets.font, sizes.userFont, signal),
    label ? measureTextWidth(labelText(label), assets.font, sizes.chipFont, signal) : 0,
  ]);
  const layout = computeLayout(sizes, { width, height, userTextW });
  const chip = label ? computeChipLayout(sizes, labelTextW) : null;

  const at = (name: string) => join(dir, name);
  const format = avatar && avatarFormat(avatar);
  if (avatar && format) await writeFile(at("avatar-source"), avatar);
  const drawInitial = () =>
    renderInitialAvatar(username, layout.avatarSize, assets.font, at("avatar.png"), signal);
  await Promise.all([
    format
      ? renderCircularAvatar({ path: at("avatar-source"), format }, layout.avatarSize, at("avatar.png"), signal).catch(
          drawInitial,
        )
      : drawInitial(),
    // drawtext reads its text from files, so nothing needs escaping.
    writeFile(at("username.txt"), username, "utf8"),
    label ? writeFile(at("label.txt"), labelText(label), "utf8") : null,
    qrUrl ? renderQrTile(qrUrl, layout.qr.size, at("qr.png"), signal) : null,
    chip ? renderChip(chip, assets.labelIcon, at("chip.png"), signal) : null,
  ]);
  await renderBadge(layout, at("avatar.png"), assets.logo, at("badge.png"), signal);

  // overlay's `format=auto` blends in a format that matches the media. The
  // default (yuv420) makes FFmpeg 5.1 squeeze the badge's colors into TV range
  // on full-range input, so Paper came out grey and Ink washed out.
  // drawtext's `ascent` is the top of this text's tallest glyph above its
  // baseline, so `y=<baseline>-ascent` puts every handle on the same baseline.
  const drawtext = (file: string, color: string, size: number, x: number, baseline: number) =>
    `drawtext=fontfile='${assets.font}':textfile='${file}':fontcolor=${color}:fontsize=${size}:x=${x}:y=${baseline}-ascent`;
  const steps: { with?: string; filter: string }[] = [
    { with: "[1:v]", filter: `overlay=${layout.pillX}:${layout.pillY}:format=auto` },
    { filter: drawtext(at("username.txt"), TEXT_COLOR, layout.userFont, layout.textX, layout.userBaseline) },
  ];
  const inputs = [at("badge.png")];
  if (chip) {
    inputs.push(at("chip.png"));
    steps.push({ with: `[${inputs.length}:v]`, filter: `overlay=${chip.x}:${chip.y}:format=auto` });
    steps.push({ filter: drawtext(at("label.txt"), LABEL_COLOR, chip.font, chip.textX, chip.baseline) });
  }
  if (qrUrl) {
    inputs.push(at("qr.png"));
    steps.push({ with: `[${inputs.length}:v]`, filter: `overlay=${layout.qr.x}:${layout.qr.y}:format=auto` });
  }
  const filterGraph = steps
    .map((step, i) => {
      const input = i === 0 ? "[0:v]" : `[v${i}]`;
      const output = i === steps.length - 1 ? "[vout]" : `[v${i + 1}]`;
      return `${input}${step.with ?? ""}${step.filter}${output}`;
    })
    .join(";");
  return { inputs, filterGraph };
}
