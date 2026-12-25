// tgcloud/lib/merkle_log.js
// Trust OS v4.1.0 — Append-Only Public Transparency Log (Binary Merkle Tree with domain separation).
// Reuses pure synchronous FIPS 180-4 SHA-256 from ./crest.js so it works in Node, Workers & tgcloud.

import { tkCrestSha256 } from './crest.js';

const EMPTY_SHA256 = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function hexToBytes(hex) {
  const clean = String(hex || '').trim().toLowerCase();
  const out = new Uint8Array(clean.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function sha256Bytes(u8) {
  // Reuse binary string safely via byte-preserving latin-1? No — use pure binary SHA-256 below
  // to stay 100% exact for arbitrary 0x00/0x01/raw-hash byte inputs.
  const K = SHA256_K;
  const len = u8.length;
  const paddedLen = Math.ceil((len + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(u8, 0);
  padded[len] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setUint32(paddedLen - 8, Math.floor(len / 0x20000000), false);
  dv.setUint32(paddedLen - 4, (len << 3) >>> 0, false);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  const rotr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  odv.setUint32(0, h0, false); odv.setUint32(4, h1, false);
  odv.setUint32(8, h2, false); odv.setUint32(12, h3, false);
  odv.setUint32(16, h4, false); odv.setUint32(20, h5, false);
  odv.setUint32(24, h6, false); odv.setUint32(28, h7, false);
  return bytesToHex(out);
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export function merkleLeafHash(entryHashHex) {
  const payload = tkCrestSha256(String(entryHashHex || '').trim().toLowerCase());
  const buf = new Uint8Array(1 + payload.length);
  buf[0] = 0x00;
  buf.set(payload, 1);
  return sha256Bytes(buf);
}

export function merkleNodeHash(leftHex, rightHex) {
  const l = hexToBytes(leftHex);
  const r = hexToBytes(rightHex);
  const buf = new Uint8Array(1 + l.length + r.length);
  buf[0] = 0x01;
  buf.set(l, 1);
  buf.set(r, 1 + l.length);
  return sha256Bytes(buf);
}

export function buildMerkleTree(leafHexes = []) {
  const leaves = leafHexes.map((h) => String(h || '').toLowerCase());
  if (leaves.length === 0) {
    return { root: EMPTY_SHA256, treeSize: 0, leaves: [], levels: [[]] };
  }
  const levels = [leaves.slice()];
  while (levels[levels.length - 1].length > 1) {
    const prev = levels[levels.length - 1];
    const next = [];
    for (let i = 0; i < prev.length; i += 2) {
      if (i + 1 < prev.length) next.push(merkleNodeHash(prev[i], prev[i + 1]));
      else next.push(prev[i]); // unpaired carry-up (no CVE-2012-2459 duplicate-leaf hash)
    }
    levels.push(next);
  }
  return {
    root: levels[levels.length - 1][0],
    treeSize: leaves.length,
    leaves,
    levels,
  };
}

export function generateInclusionProof(tree, index) {
  const idx = Math.floor(Number(index));
  if (!tree || !Number.isSafeInteger(idx) || idx < 0 || idx >= tree.treeSize) {
    throw new Error(`Invalid Merkle leaf index: ${index}`);
  }
  const path = [];
  let pos = idx;
  for (let l = 0; l < tree.levels.length - 1; l++) {
    const lvl = tree.levels[l];
    if (pos % 2 === 0) {
      if (pos + 1 < lvl.length) path.push({ side: 'R', hash: lvl[pos + 1] });
    } else {
      path.push({ side: 'L', hash: lvl[pos - 1] });
    }
    pos = Math.floor(pos / 2);
  }
  return {
    index: idx,
    treeSize: tree.treeSize,
    leafHash: tree.leaves[idx],
    root: tree.root,
    path,
  };
}

export function verifyInclusionProof({ leafHash, root, path = [] }) {
  let acc = String(leafHash || '').toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(acc)) return false;
  for (const step of path) {
    const h = String(step?.hash || '').toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(h)) return false;
    if (step.side === 'L') acc = merkleNodeHash(h, acc);
    else if (step.side === 'R') acc = merkleNodeHash(acc, h);
    else return false;
  }
  return acc === String(root || '').toLowerCase();
}

export function maskTargetRef(rawRef) {
  const s = String(rawRef || '').trim();
  if (!s) return '';
  if (s === '193723111') return 'root:193723111';
  if (/^-?\d{5,}$/.test(s)) return `id:••••${s.slice(-4)}`;
  return s.slice(0, 48);
}

export function buildTransparencyLogSnapshot({
  auditRows = [],
  chainCheck = null,
  issuerDid = 'did:web:trustkey.forgex4.com',
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  const sorted = [...auditRows].sort((a, b) => Number(a.id || 0) - Number(b.id || 0));
  const entries = sorted.map((row, idx) => {
    const entryHash = String(row.entryHash || '').toLowerCase();
    return {
      leafIndex: idx,
      auditId: String(row.auditId || ''),
      action: String(row.action || '').slice(0, 64),
      actorRole: Number(row.actorTelegramId) === 193723111 ? 'root_operator' : 'admin',
      targetTag: maskTargetRef(row.targetRef),
      reason: String(row.reason || '').slice(0, 160),
      prevHash: String(row.prevHash || '').toLowerCase(),
      entryHash,
      leafHash: merkleLeafHash(entryHash),
      createdAt: Number(row.createdAt || 0),
    };
  });

  const tree = buildMerkleTree(entries.map((e) => e.leafHash));
  const headEntry = entries.length > 0 ? entries[entries.length - 1] : null;
  const chainValid = chainCheck ? Boolean(chainCheck.valid) : true;

  return {
    version: 'tklog-v1',
    algorithm: 'SHA-256-MERKLE-CARRYUP',
    issuerDid,
    treeSize: tree.treeSize,
    merkleRoot: tree.root,
    chainValid,
    checkedCount: chainCheck ? Number(chainCheck.checkedCount || entries.length) : entries.length,
    chainHeadHash: chainCheck?.headHash || headEntry?.entryHash || '0'.repeat(64),
    updatedAt: Number(nowSec),
    entries,
  };
}
