import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';

const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(rootDir, 'public', 'icon');
mkdirSync(outDir, { recursive: true });

const crcTable = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  crcTable[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBytes = Buffer.from(type, 'ascii');
  const lenBytes = Buffer.alloc(4);
  lenBytes.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBytes, data]);
  const crcBytes = Buffer.alloc(4);
  crcBytes.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBytes, typeBytes, data, crcBytes]);
}

function encodeRgbaPng(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4 + 1;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y++) {
    raw[y * stride] = 0;
    rgba.copy(raw, y * stride + 1, y * width * 4, (y + 1) * width * 4);
  }

  const idat = deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function sdRoundBox(px, py, cx, cy, halfW, halfH, radius) {
  const dx = Math.abs(px - cx) - (halfW - radius);
  const dy = Math.abs(py - cy) - (halfH - radius);
  return Math.hypot(Math.max(dx, 0), Math.max(dy, 0)) + Math.min(Math.max(dx, dy), 0) - radius;
}

function pointInPolygon(px, py, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const xi = poly[i][0];
    const yi = poly[i][1];
    const xj = poly[j][0];
    const yj = poly[j][1];
    const intersect = yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

// Polygons mapped in 64x64 coordinate space for the Cobalt Tile Vault icon
const CUBE_TOP_POLY = [
  [32.0, 12.0],
  [49.3, 22.0],
  [32.0, 32.0],
  [14.7, 22.0],
];

const CUBE_LEFT_POLY = [
  [14.7, 22.0],
  [32.0, 32.0],
  [32.0, 52.0],
  [14.7, 42.0],
];

const CUBE_RIGHT_POLY = [
  [32.0, 32.0],
  [49.3, 22.0],
  [49.3, 42.0],
  [32.0, 52.0],
];

const KEYHOLE_STEM_POLY = [
  [29.4, 32.3],
  [34.6, 32.3],
  [35.5, 42.2],
  [28.5, 42.2],
];

function samplePixel64(x64, y64, variant) {
  // Squircle container
  const tileDist = sdRoundBox(x64, y64, 32, 32, 30, 30, 15);
  if (tileDist > 0) return [0, 0, 0, 0];

  const isDark = variant === 'dark';

  // Diagonal tile gradient: Cobalt Tile (#3B82F6 -> #1D4ED8) or Midnight Cobalt (#151C2E -> #0B0F1A)
  const tBg = Math.max(0, Math.min(1, (x64 - 4 + (y64 - 4)) / 112));
  let r = isDark ? 21 * (1 - tBg) + 11 * tBg : 59 * (1 - tBg) + 29 * tBg;
  let g = isDark ? 28 * (1 - tBg) + 15 * tBg : 130 * (1 - tBg) + 78 * tBg;
  let b = isDark ? 46 * (1 - tBg) + 26 * tBg : 246 * (1 - tBg) + 216 * tBg;

  // 2px outer rim composited over tile gradient
  if (tileDist > -2.0) {
    if (isDark) {
      r = r * 0.4 + 59 * 0.6;
      g = g * 0.4 + 130 * 0.6;
      b = b * 0.4 + 246 * 0.6;
    } else {
      r = r * 0.55 + 147 * 0.45;
      g = g * 0.55 + 197 * 0.45;
      b = b * 0.55 + 253 * 0.45;
    }
  }

  // Keyhole cutout reveals underlying tile gradient
  const inKeyhole =
    Math.hypot(x64 - 32.0, y64 - 30.5) <= 3.9 || pointInPolygon(x64, y64, KEYHOLE_STEM_POLY);

  if (!inKeyhole) {
    if (pointInPolygon(x64, y64, CUBE_TOP_POLY)) return [255, 255, 255, 255]; // #FFFFFF
    if (pointInPolygon(x64, y64, CUBE_LEFT_POLY)) {
      return isDark ? [96, 165, 250, 255] : [219, 234, 254, 255]; // #60A5FA / #DBEAFE
    }
    if (pointInPolygon(x64, y64, CUBE_RIGHT_POLY)) {
      return isDark ? [37, 99, 235, 255] : [147, 197, 253, 255]; // #2563EB / #93C5FD
    }
  }

  return [r, g, b, 255];
}

function renderZeroLatchIcon(size, variant = 'light') {
  const rgba = Buffer.alloc(size * size * 4);
  const sub = 4;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let accR = 0;
      let accG = 0;
      let accB = 0;
      let accA = 0;

      for (let sy = 0; sy < sub; sy++) {
        for (let sx = 0; sx < sub; sx++) {
          const x64 = ((x + (sx + 0.5) / sub) / size) * 64;
          const y64 = ((y + (sy + 0.5) / sub) / size) * 64;
          const [r, g, b, a] = samplePixel64(x64, y64, variant);
          accR += r * (a / 255);
          accG += g * (a / 255);
          accB += b * (a / 255);
          accA += a;
        }
      }

      const samples = sub * sub;
      const outA = accA / samples;
      const idx = (y * size + x) * 4;
      if (outA > 0) {
        const alphaNorm = outA / 255;
        rgba[idx] = Math.min(255, Math.round(accR / samples / alphaNorm));
        rgba[idx + 1] = Math.min(255, Math.round(accG / samples / alphaNorm));
        rgba[idx + 2] = Math.min(255, Math.round(accB / samples / alphaNorm));
        rgba[idx + 3] = Math.min(255, Math.round(outA));
      } else {
        rgba[idx] = 0;
        rgba[idx + 1] = 0;
        rgba[idx + 2] = 0;
        rgba[idx + 3] = 0;
      }
    }
  }

  return encodeRgbaPng(size, size, rgba);
}

for (const size of [16, 32, 48, 128]) {
  const lightPng = renderZeroLatchIcon(size, 'light');
  const lightOut = join(outDir, `${size}.png`);
  writeFileSync(lightOut, lightPng);
  console.log(`[generate-icons] Wrote ${lightOut} (${lightPng.length} bytes)`);

  const darkPng = renderZeroLatchIcon(size, 'dark');
  const darkOut = join(outDir, `dark-${size}.png`);
  writeFileSync(darkOut, darkPng);
  console.log(`[generate-icons] Wrote ${darkOut} (${darkPng.length} bytes)`);
}
