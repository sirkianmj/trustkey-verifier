// tgcloud/lib/phash.js
// Trust OS v4.1.0 — Compression-Resilient 64-bit Perceptual Difference Hash (dHash).
// Pure synchronous JS (zero imports) for Node, browsers & Workers.

const POP4 = [0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4];

export function computeDHash64FromRgba(rgba, width, height) {
  const w = Math.max(1, Math.floor(Number(width || 0)));
  const h = Math.max(1, Math.floor(Number(height || 0)));
  if (!rgba || rgba.length < w * h * 4) {
    throw new Error('Invalid RGBA buffer for dHash');
  }
  const cols = 9;
  const rows = 8;
  const grid = new Float64Array(cols * rows);

  for (let gy = 0; gy < rows; gy++) {
    const y0 = Math.floor((gy * h) / rows);
    const y1 = Math.max(y0 + 1, Math.floor(((gy + 1) * h) / rows));
    for (let gx = 0; gx < cols; gx++) {
      const x0 = Math.floor((gx * w) / cols);
      const x1 = Math.max(x0 + 1, Math.floor(((gx + 1) * w) / cols));
      let sum = 0;
      let count = 0;
      for (let y = y0; y < y1 && y < h; y++) {
        const rowOff = y * w * 4;
        for (let x = x0; x < x1 && x < w; x++) {
          const p = rowOff + x * 4;
          sum += 0.299 * rgba[p] + 0.587 * rgba[p + 1] + 0.114 * rgba[p + 2];
          count++;
        }
      }
      grid[gy * cols + gx] = count > 0 ? sum / count : 0;
    }
  }

  let hex = '';
  for (let gy = 0; gy < rows; gy++) {
    let byte = 0;
    for (let gx = 0; gx < 8; gx++) {
      const bit = grid[gy * cols + gx] > grid[gy * cols + gx + 1] ? 1 : 0;
      byte = (byte << 1) | bit;
    }
    hex += byte.toString(16).padStart(2, '0');
  }
  return hex;
}

export function dhashHammingDistance(hexA, hexB) {
  const a = String(hexA || '').trim().toLowerCase();
  const b = String(hexB || '').trim().toLowerCase();
  if (!/^[a-f0-9]{16}$/.test(a) || !/^[a-f0-9]{16}$/.test(b)) return 64;
  let dist = 0;
  for (let i = 0; i < 16; i++) {
    dist += POP4[parseInt(a[i], 16) ^ parseInt(b[i], 16)];
  }
  return dist;
}

export function classifyDHashDistance(distance) {
  const d = Number(distance);
  if (!Number.isFinite(d) || d < 0) return { match: false, grade: 'invalid', label: 'Invalid fingerprint' };
  if (d <= 4) {
    return { match: true, grade: 'exact_visual_match', label: 'Visually identical (consistent with lossless or lightly recompressed copy)' };
  }
  if (d <= 10) {
    return { match: true, grade: 'near_visual_match', label: 'Near match (consistent with resizing or heavier compression)' };
  }
  return { match: false, grade: 'no_match', label: 'Visually distinct image' };
}
