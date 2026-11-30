/**
 * Deterministic pure-Node PNG shield icon generator.
 * Produces byte-identical 16, 32, 48, and 128 px PNGs for grey, green, amber,
 * and red toolbar shield states without external image libraries.
 */

import { deflateSync } from "node:zlib";

const TONES = {
  grey: { fill: [110, 108, 104, 255], stroke: [68, 66, 62, 255], glyph: [245, 243, 238, 255] },
  green: { fill: [27, 122, 67, 255], stroke: [16, 82, 44, 255], glyph: [255, 255, 255, 255] },
  amber: { fill: [194, 107, 12, 255], stroke: [133, 72, 6, 255], glyph: [255, 255, 255, 255] },
  red: { fill: [198, 40, 40, 255], stroke: [130, 22, 22, 255], glyph: [255, 255, 255, 255] },
};

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBytes = Buffer.from(type, "ascii");
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const body = Buffer.concat([typeBytes, data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body), 0);
  return Buffer.concat([len, body, crc]);
}

function encodePngRgba(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * (stride + 1)] = 0; // filter type None
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }

  const compressed = deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", compressed),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
}

function insideShield(nx, ny) {
  // Normalized coordinates in [-1, 1].
  if (ny < -0.82 || ny > 0.88) return false;
  let maxX;
  if (ny <= 0.08) {
    maxX = 0.74 - 0.04 * Math.abs(ny + 0.35);
  } else {
    const t = (ny - 0.08) / 0.80;
    maxX = 0.72 * (1 - t * t);
  }
  return Math.abs(nx) <= maxX;
}

function insideInnerShield(nx, ny) {
  return insideShield(nx / 0.86, ny / 0.86);
}

function onGlyph(tone, nx, ny) {
  if (tone === "green") {
    // Checkmark
    const d1 = Math.abs(ny - (nx + 0.14));
    const seg1 = nx >= -0.34 && nx <= -0.04 && d1 < 0.11;
    const d2 = Math.abs(ny - (-nx * 1.15 + 0.06));
    const seg2 = nx >= -0.06 && nx <= 0.36 && d2 < 0.11;
    return seg1 || seg2;
  }
  if (tone === "red" || tone === "amber") {
    // Exclamation mark
    const bar = Math.abs(nx) <= 0.10 && ny >= -0.44 && ny <= 0.10;
    const dot = nx * nx + (ny - 0.36) * (ny - 0.36) <= 0.11 * 0.11;
    return bar || dot;
  }
  // Grey: subtle horizontal dash
  return Math.abs(nx) <= 0.28 && Math.abs(ny) <= 0.08;
}

export function renderShieldPng(tone, size) {
  const palette = TONES[tone];
  const rgba = Buffer.alloc(size * size * 4);
  for (let y = 0; y < size; y += 1) {
    const ny = ((y + 0.5) / size) * 2 - 1;
    for (let x = 0; x < size; x += 1) {
      const nx = ((x + 0.5) / size) * 2 - 1;
      const idx = (y * size + x) * 4;
      let color = [0, 0, 0, 0];
      if (insideShield(nx, ny)) {
        if (!insideInnerShield(nx, ny)) {
          color = palette.stroke;
        } else if (onGlyph(tone, nx, ny)) {
          color = palette.glyph;
        } else {
          color = palette.fill;
        }
      }
      rgba[idx] = color[0];
      rgba[idx + 1] = color[1];
      rgba[idx + 2] = color[2];
      rgba[idx + 3] = color[3];
    }
  }
  return encodePngRgba(size, size, rgba);
}

export const ICON_TONES = Object.keys(TONES);
export const ICON_SIZES = [16, 32, 48, 128];
