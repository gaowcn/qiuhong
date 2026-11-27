'use strict';

// 生成应用图标与菜单栏模板图标（纯 Node，无需额外依赖）
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const raw = Buffer.alloc((width * 4 + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (width * 4 + 1)] = 0;
    rgba.copy(raw, y * (width * 4 + 1) + 1, y * width * 4, (y + 1) * width * 4);
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  return Buffer.concat([
    sig,
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw, { level: 9 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}

function clamp01(v) {
  return Math.max(0, Math.min(1, v));
}

function smooth(edge0, edge1, x) {
  const t = clamp01((x - edge0) / (edge1 - edge0));
  return t * t * (3 - 2 * t);
}

// 有符号距离：圆角矩形
function sdRoundRect(px, py, cx, cy, hw, hh, r) {
  const qx = Math.abs(px - cx) - hw + r;
  const qy = Math.abs(py - cy) - hh + r;
  return (
    Math.min(Math.max(qx, qy), 0) +
    Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) -
    r
  );
}

function blend(dst, i, r, g, b, a) {
  const srcA = a;
  const dstA = dst[i + 3] / 255;
  const outA = srcA + dstA * (1 - srcA);
  if (outA <= 0) return;
  dst[i] = Math.round((r * srcA + dst[i] * dstA * (1 - srcA)) / outA);
  dst[i + 1] = Math.round((g * srcA + dst[i + 1] * dstA * (1 - srcA)) / outA);
  dst[i + 2] = Math.round((b * srcA + dst[i + 2] * dstA * (1 - srcA)) / outA);
  dst[i + 3] = Math.round(outA * 255);
}

// 按有符号距离函数填充形状
function paintSdf(buf, size, color, box, sdf, alpha = 1) {
  const minX = Math.max(0, Math.floor(box[0] - 2));
  const maxX = Math.min(size - 1, Math.ceil(box[2] + 2));
  const minY = Math.max(0, Math.floor(box[1] - 2));
  const maxY = Math.min(size - 1, Math.ceil(box[3] + 2));
  for (let y = minY; y <= maxY; y++) {
    for (let x = minX; x <= maxX; x++) {
      const cover = 1 - smooth(-1, 1, sdf(x + 0.5, y + 0.5));
      if (cover > 0) {
        blend(buf, (y * size + x) * 4, color[0], color[1], color[2], cover * alpha);
      }
    }
  }
}

// 变宽笔触：沿三次贝塞尔采样圆点，半径由 rootR 收细到 tipR
function taperSdf(p0, c1, c2, p3, rootR, tipR, steps) {
  const dots = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const mt = 1 - t;
    const a = mt * mt * mt;
    const b = 3 * mt * mt * t;
    const c = 3 * mt * t * t;
    const d = t * t * t;
    dots.push([
      a * p0[0] + b * c1[0] + c * c2[0] + d * p3[0],
      a * p0[1] + b * c1[1] + c * c2[1] + d * p3[1],
      tipR + (rootR - tipR) * Math.pow(1 - t, 0.75),
    ]);
  }
  return (px, py) => {
    let best = Infinity;
    for (let i = 0; i < dots.length; i++) {
      const dot = dots[i];
      const v = Math.hypot(px - dot[0], py - dot[1]) - dot[2];
      if (v < best) best = v;
    }
    return best;
  };
}

// 品牌标识：与界面空状态里的 SVG 完全同源（96 网格）
const MARK_MAIN = [
  [[21, 50], [28, 48], [33, 43], [36, 36]],
  [[36, 36], [39, 44], [44, 49], [51, 51]],
  [[51, 51], [58, 49], [63, 44], [66, 36]],
  [[66, 36], [69, 43], [74, 48], [81, 50]],
];
const MARK_BELLY = [[[44, 64], [49, 67], [55, 67], [60, 64]]];

// 96 网格 → 画布：图标主体占画布 89%，居中
function markPoint(v, size, scale) {
  const unit = ((size * 0.89) / 84) * scale;
  return [size / 2 + (v[0] - 48) * unit, size / 2 + (v[1] - 48) * unit];
}

// 按贝塞尔描边（圆头）
function strokeMark(buf, size, seg, r, color, alpha, scale) {
  const [p0, c1, c2, p1] = seg.map((v) => markPoint(v, size, scale));
  const len =
    Math.hypot(c1[0] - p0[0], c1[1] - p0[1]) +
    Math.hypot(c2[0] - c1[0], c2[1] - c1[1]) +
    Math.hypot(p1[0] - c2[0], p1[1] - c2[1]);
  const steps = Math.max(48, Math.ceil(len / Math.max(r * 0.5, 0.5)));
  const box = [
    Math.min(p0[0], c1[0], c2[0], p1[0]) - r,
    Math.min(p0[1], c1[1], c2[1], p1[1]) - r,
    Math.max(p0[0], c1[0], c2[0], p1[0]) + r,
    Math.max(p0[1], c1[1], c2[1], p1[1]) + r,
  ];
  paintSdf(buf, size, color, box, taperSdf(p0, c1, c2, p1, r, r, steps), alpha);
}

function drawMark(buf, size, color, radiusRatio, opts = {}) {
  const r = size * radiusRatio;
  const scale = opts.scale || 1;
  for (const seg of MARK_MAIN) strokeMark(buf, size, seg, r, color, 1, scale);
  if (opts.belly) {
    for (const seg of MARK_BELLY) strokeMark(buf, size, seg, r * 0.72, color, 0.8, scale);
  }
}

function appIconPng(size) {
  const buf = Buffer.alloc(size * size * 4);
  const unit = (size * 0.89) / 84;
  const hw = 42 * unit;
  const radius = 22 * unit;
  const x0 = size / 2 - hw;
  const span = hw * 4;

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const i = (y * size + x) * 4;
      const d = sdRoundRect(x + 0.5, y + 0.5, size / 2, size / 2, hw, hw, radius);
      const cover = 1 - smooth(-1, 1, d);
      if (cover <= 0) continue;

      // 左上深松绿 → 右下秋橙
      const t = clamp01((x + 0.5 - x0 + (y + 0.5 - x0)) / span);
      const r = 20 + (208 - 20) * t;
      const g = 82 + (138 - 82) * t;
      const b = 76 + (62 - 76) * t;
      blend(buf, i, Math.round(r), Math.round(g), Math.round(b), cover);
    }
  }

  drawMark(buf, size, [255, 255, 255], 0.0265, { belly: true });

  return encodePng(size, size, buf);
}

function generateAppIcon(size, outPath) {
  fs.writeFileSync(outPath, appIconPng(size));
}

// Windows ICO：多尺寸 PNG 内嵌（Vista 及以上支持）
function generateIco(outPath) {
  // Windows 实际只用到 16/24/32/48/256，砍掉 64/128 两档以减小 ico 体积
  const sizes = [16, 24, 32, 48, 256];
  const images = sizes.map((size) => appIconPng(size));
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(images.length, 4);
  const entries = Buffer.alloc(16 * images.length);
  let offset = 6 + entries.length;
  images.forEach((png, i) => {
    const at = i * 16;
    // 256 在 ICO 目录里用 0 表示
    entries[at] = sizes[i] >= 256 ? 0 : sizes[i];
    entries[at + 1] = sizes[i] >= 256 ? 0 : sizes[i];
    entries.writeUInt16LE(1, at + 4);
    entries.writeUInt16LE(32, at + 6);
    entries.writeUInt32LE(png.length, at + 8);
    entries.writeUInt32LE(offset, at + 12);
    offset += png.length;
  });
  fs.writeFileSync(outPath, Buffer.concat([header, entries].concat(images)));
}

function generateTray(size, outPath) {
  const buf = Buffer.alloc(size * size * 4);
  // 托盘：单色标识剪影，与 App 图标同源
  drawMark(buf, size, [0, 0, 0], 0.075, { scale: 1.28 });
  fs.writeFileSync(outPath, encodePng(size, size, buf));
}

const outDir = path.join(__dirname, '..', 'src', 'renderer', 'assets');
const buildAssets = path.join(__dirname, 'assets');
fs.mkdirSync(outDir, { recursive: true });
fs.mkdirSync(buildAssets, { recursive: true });
// 1024 母版仅构建期生成 .iconset 用，放在 scripts/assets 不进包；
// 运行期窗口/托盘/关于图标 256×256 完全够用，缩小进包体积
generateAppIcon(1024, path.join(buildAssets, 'icon-1024.png'));
generateAppIcon(256, path.join(outDir, 'icon.png'));
generateIco(path.join(outDir, 'icon.ico'));
generateTray(18, path.join(outDir, 'trayTemplate.png'));
generateTray(36, path.join(outDir, 'trayTemplate@2x.png'));
console.log('icons written to', outDir);
