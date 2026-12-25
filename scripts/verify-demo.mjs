// scripts/verify-demo.mjs
// Independently verifies Trust OS hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 credentials,
// RFC 9901 SD-JWT disclosures, and (with --live) the public Merkle Transparency Log + STH.

import crypto from 'node:crypto';
import fs from 'node:fs';
import { verifyOpenId4VpPresentation } from '../lib/oid4vp.js';
import { verifyHybridMessage } from '../lib/pqc.js';

const b64uToBytes = (s) => {
  const clean = String(s || '').trim().replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');
  return new Uint8Array(Buffer.from(clean + '='.repeat((4 - (clean.length % 4)) % 4), 'base64'));
};

const sha256Hex = (u8) => crypto.createHash('sha256').update(u8).digest('hex');

const computeLeafHash = (entryHash) => {
  const inner = crypto.createHash('sha256').update(String(entryHash || '').toLowerCase(), 'utf8').digest();
  return sha256Hex(Buffer.concat([Buffer.from([0x00]), inner]));
};

const computeNodeHash = (leftHex, rightHex) => {
  const buf = Buffer.concat([Buffer.from([0x01]), Buffer.from(leftHex, 'hex'), Buffer.from(rightHex, 'hex')]);
  return sha256Hex(buf);
};

const computeCarryUpRoot = (leaves) => {
  if (!leaves.length) return 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';
  let lvl = leaves.slice();
  while (lvl.length > 1) {
    const next = [];
    for (let i = 0; i < lvl.length; i += 2) {
      next.push(i + 1 < lvl.length ? computeNodeHash(lvl[i], lvl[i + 1]) : lvl[i]);
    }
    lvl = next;
  }
  return lvl[0];
};

const didDoc = JSON.parse(fs.readFileSync(new URL('../did/did.json', import.meta.url), 'utf8'));
const sample = JSON.parse(fs.readFileSync(new URL('../samples/sample-sdjwt.json', import.meta.url), 'utf8'));

console.log('=== Offline Hybrid Credential Verification (Ed25519 + ML-DSA-65) ===');
const validRes = await verifyOpenId4VpPresentation({
  vpToken: sample.validVpToken,
  expectedQueryId: 'trustos_identity',
  expectedNonce: 'trustos-public-demo-v45',
  didDoc,
  requireNonce: true,
});
console.log('Valid sample:', {
  ok: validRes.ok,
  keyId: validRes.keyId,
  algorithm: validRes.algorithm,
  hybridVerified: validRes.hybridVerified,
  mlDsa65SignatureBytes: validRes.mlDsa65SignatureBytes,
  disclosedClaims: validRes.disclosedClaims,
});
if (!validRes.ok || !validRes.hybridVerified) {
  throw new Error('Offline valid sample verification failed!');
}

const tamperedRes = await verifyOpenId4VpPresentation({
  vpToken: sample.tamperedVpToken,
  expectedQueryId: 'trustos_identity',
  expectedNonce: 'trustos-public-demo-v45',
  didDoc,
  requireNonce: true,
});
console.log('Tampered sample:', { ok: tamperedRes.ok, reason: tamperedRes.reason });
if (tamperedRes.ok) {
  throw new Error('Tampered sample unexpectedly verified!');
}

if (process.argv.includes('--live')) {
  console.log('\n=== Live Transparency Log & Hybrid STH Audit ===');
  const t = Date.now();
  const liveDid = await (await fetch(`https://trustkey.forgex4.com/.well-known/did.json?t=${t}`, { cache: 'no-store' })).json();
  const logData = await (await fetch(`https://trustkey.forgex4.com/log/entries.json?t=${t}`, { cache: 'no-store' })).json();
  const entries = Array.isArray(logData.entries) ? logData.entries : [];

  const GENESIS_PREV_HASH = 'genesis_trust_os_audit_v1';
  let prev = GENESIS_PREV_HASH;
  let chainOk = Boolean(logData.chainValid);
  const leaves = [];
  for (const e of entries) {
    if (String(e.prevHash).toLowerCase() !== prev) chainOk = false;
    const lh = computeLeafHash(e.entryHash);
    if (lh !== String(e.leafHash).toLowerCase()) chainOk = false;
    leaves.push(lh);
    prev = String(e.entryHash).toLowerCase();
  }
  const headMatches = entries.length === 0 || prev === String(logData.chainHeadHash || '').toLowerCase();
  if (!headMatches) chainOk = false;
  const root = computeCarryUpRoot(leaves);
  const rootOk = root === String(logData.merkleRoot || '').toLowerCase();

  const sth = logData.sth;
  if (!sth?.jwt) throw new Error('Live STH missing!');
  const [h, p, s] = sth.jwt.split('.');
  const sigEnv = JSON.parse(Buffer.from(b64uToBytes(s)).toString('utf8'));
  const vm = (liveDid.verificationMethod || []).find((m) => String(m.id || '').endsWith(`#${sth.keyId}`));
  if (!vm) throw new Error(`Key #${sth.keyId} not found in live did.json`);

  const edPub = await crypto.subtle.importKey('spki', b64uToBytes(vm.ed25519PublicKeySpki), { name: 'Ed25519' }, false, ['verify']);
  const mlPub = b64uToBytes(vm.mlDsa65PublicKeyBase64Url);
  const sthOk = await verifyHybridMessage(
    `${h}.${p}`,
    {
      algorithm: sigEnv.alg,
      version: sigEnv.v,
      ed25519Signature: b64uToBytes(sigEnv.ed25519),
      mlDsa65Signature: b64uToBytes(sigEnv.mldsa65),
    },
    edPub,
    mlPub
  );

  console.log('Live audit:', {
    treeSize: entries.length,
    chainIntact: chainOk,
    chainHeadMatches: headMatches,
    merkleRootMatches: rootOk,
    merkleRoot: root,
    sthKeyId: sth.keyId,
    hybridSthVerified: sthOk,
    localDidMatchesLiveDid: liveDid.verificationMethod?.[0]?.id === didDoc.verificationMethod?.[0]?.id,
  });
  if (!chainOk || !rootOk || !sthOk) {
    throw new Error('Live Transparency Log audit failed!');
  }
}

console.log('\nALL VERIFICATION CHECKS PASSED.');
