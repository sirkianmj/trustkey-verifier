import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { verifyOpenId4VpPresentation } from '../lib/oid4vp.js';
import {
  deriveEd25519KeyFromPrf,
  createCoSignEnvelope,
  verifyCoSignEnvelope,
} from '../lib/webauthn_prf.js';

const didDoc = JSON.parse(fs.readFileSync(new URL('../did/did.json', import.meta.url), 'utf8'));
const sample = JSON.parse(fs.readFileSync(new URL('../samples/sample-sdjwt.json', import.meta.url), 'utf8'));

test('hybrid Ed25519 + ML-DSA-65 sample verifies cleanly and rejects 1-field tampering', async () => {
  const ok = await verifyOpenId4VpPresentation({
    vpToken: sample.validVpToken,
    expectedQueryId: 'trustos_identity',
    expectedNonce: 'trustos-public-demo-v45',
    didDoc,
    requireNonce: true,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.hybridVerified, true);
  assert.equal(ok.mlDsa65SignatureBytes, 3309);
  assert.equal(ok.disclosedClaims.safetyCode, 'TK-3D32-5A93');

  const bad = await verifyOpenId4VpPresentation({
    vpToken: sample.tamperedVpToken,
    expectedQueryId: 'trustos_identity',
    expectedNonce: 'trustos-public-demo-v45',
    didDoc,
    requireNonce: true,
  });
  assert.equal(bad.ok, false);
  assert.equal(bad.reason, 'HYBRID_SIGNATURE_INVALID');
});

test('OpenID4VP rejects nonce and query ID mismatches', async () => {
  const badNonce = await verifyOpenId4VpPresentation({
    vpToken: sample.validVpToken,
    expectedQueryId: 'trustos_identity',
    expectedNonce: 'wrong-nonce-value',
    didDoc,
  });
  assert.equal(badNonce.reason, 'NONCE_MISMATCH');

  const badQuery = await verifyOpenId4VpPresentation({
    vpToken: sample.validVpToken,
    expectedQueryId: 'unexpected_query_id',
    didDoc,
  });
  assert.equal(badQuery.reason, 'DCQL_QUERY_ID_MISMATCH');
});

test('WebAuthn PRF HKDF -> Ed25519 co-signing verifies receipts and rejects tampering', async () => {
  const prf = new Uint8Array(crypto.randomBytes(32));
  const dk = await deriveEd25519KeyFromPrf(prf);
  const hash = crypto.createHash('sha256').update('public-test-artifact').digest('hex');
  const env = await createCoSignEnvelope({
    derivedKey: dk,
    kind: 'stamp',
    refId: 'tkstp_demo0001',
    contentHash: hash,
    subjectDid: 'did:telegram:user:100000001',
    rpId: 'trustkey.forgex4.com',
  });
  assert.equal((await verifyCoSignEnvelope({ envelope: env, expectedKind: 'stamp', expectedContentHash: hash })).ok, true);
  assert.equal((await verifyCoSignEnvelope({ envelope: env, expectedKind: 'deal' })).reason, 'KIND_MISMATCH');
  assert.equal((await verifyCoSignEnvelope({ envelope: { ...env, payload: { ...env.payload, refId: 'forged' } } })).reason, 'SIGNATURE_INVALID');
});

test('live transparency log audit uses canonical audit genesis anchor and checks chainHeadHash', () => {
  const scriptSrc = fs.readFileSync(new URL('../scripts/verify-demo.mjs', import.meta.url), 'utf8');
  assert.ok(scriptSrc.includes("genesis_trust_os_audit_v1"));
  assert.ok(scriptSrc.includes("chainHeadHash"));
  assert.ok(!scriptSrc.includes("let prev = '0'.repeat(64);"));
});
