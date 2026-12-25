// tgcloud/lib/webauthn_prf.js
// Trust OS v4.6.0 — Hardware-Backed WebAuthn PRF Passkey -> Ed25519 Co-Signing Engine.
// Zero 'sdk' imports so it runs identically in Node 24, browsers, Workers & tgcloud isolates.

const PRF_HKDF_SALT = new TextEncoder().encode('TRUSTKEY-WEBAUTHN-PRF-V1');
const COSIGN_DOMAIN = new TextEncoder().encode('TRUSTKEY-PRF-COSIGN-V1\0');
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00,
  0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
  0x04, 0x22, 0x04, 0x20,
]);
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);
const ALLOWED_KINDS = new Set(['deal', 'stamp', 'credential']);

function bytesToB64u(bytes) {
  let b64;
  if (typeof Buffer !== 'undefined') {
    b64 = Buffer.from(bytes).toString('base64');
  } else {
    let bin = '';
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    b64 = btoa(bin);
  }
  return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64uToBytes(str) {
  const clean = String(str || '').trim().replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!clean) return new Uint8Array(0);
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(clean + '='.repeat((4 - (clean.length % 4)) % 4), 'base64'));
  }
  const bin = atob(clean + '='.repeat((4 - (clean.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

export function canonicalCoSignJson(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonicalCoSignJson).join(',') + ']';
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalCoSignJson(value[k])).join(',') + '}';
}

function buildSigningBytes(payload) {
  const body = new TextEncoder().encode(canonicalCoSignJson(payload));
  const out = new Uint8Array(COSIGN_DOMAIN.length + body.length);
  out.set(COSIGN_DOMAIN, 0);
  out.set(body, COSIGN_DOMAIN.length);
  return out;
}

function toBytesCopy(input) {
  if (input instanceof ArrayBuffer) return new Uint8Array(input.slice(0));
  if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength));
  throw new Error('PRF_OUTPUT_INVALID');
}

function prefixMatches(bytes, prefix) {
  if (!bytes || bytes.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) {
    if (bytes[i] !== prefix[i]) return false;
  }
  return true;
}

export async function deriveEd25519KeyFromPrf(prfOutput, contextLabel = 'ed25519-cosign-seed') {
  const prfBytes = toBytesCopy(prfOutput);
  if (prfBytes.length < 32) {
    prfBytes.fill(0);
    throw new Error('PRF_OUTPUT_TOO_SHORT');
  }
  const seedBuf = new Uint8Array(32);
  const pkcs8 = new Uint8Array(48);
  try {
    const baseKey = await globalThis.crypto.subtle.importKey('raw', prfBytes, 'HKDF', false, ['deriveBits']);
    const bits = await globalThis.crypto.subtle.deriveBits(
      {
        name: 'HKDF',
        hash: 'SHA-256',
        salt: PRF_HKDF_SALT,
        info: new TextEncoder().encode(String(contextLabel || 'ed25519-cosign-seed')),
      },
      baseKey,
      256
    );
    seedBuf.set(new Uint8Array(bits), 0);
    pkcs8.set(ED25519_PKCS8_PREFIX, 0);
    pkcs8.set(seedBuf, 16);

    const extKey = await globalThis.crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
    const jwk = await globalThis.crypto.subtle.exportKey('jwk', extKey);
    const rawPub = b64uToBytes(jwk.x);
    if (rawPub.length !== 32) throw new Error('ED25519_PUBLIC_EXPORT_FAILED');

    const spki = new Uint8Array(44);
    spki.set(ED25519_SPKI_PREFIX, 0);
    spki.set(rawPub, 12);

    const fpHash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', spki));
    const privateKey = await globalThis.crypto.subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, false, ['sign']);
    return {
      algorithm: 'Ed25519-WebAuthn-PRF',
      privateKey,
      publicKeySpki: bytesToB64u(spki),
      keyFingerprint: bytesToHex(fpHash).slice(0, 16),
    };
  } finally {
    prfBytes.fill(0);
    seedBuf.fill(0);
    pkcs8.fill(0);
  }
}

export async function createCoSignEnvelope({
  derivedKey,
  kind,
  refId,
  contentHash,
  subjectDid = '',
  rpId = 'trustkey.forgex4.com',
  timestampSec = Math.floor(Date.now() / 1000),
}) {
  const cleanKind = String(kind || '').trim().toLowerCase();
  if (!ALLOWED_KINDS.has(cleanKind)) throw new Error('COSIGN_KIND_INVALID');
  const cleanRef = String(refId || '').trim().slice(0, 128);
  if (!cleanRef) throw new Error('COSIGN_REF_REQUIRED');
  const cleanHash = String(contentHash || '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(cleanHash)) throw new Error('COSIGN_HASH_INVALID');

  const payload = {
    v: 1,
    type: 'TrustOsPrfCoSignV1',
    kind: cleanKind,
    refId: cleanRef,
    contentHash: cleanHash,
    subjectDid: String(subjectDid || '').trim().slice(0, 128),
    rpId: String(rpId || 'trustkey.forgex4.com').trim().toLowerCase().slice(0, 128),
    timestampSec: Number(timestampSec),
  };
  const sigBuf = await globalThis.crypto.subtle.sign('Ed25519', derivedKey.privateKey, buildSigningBytes(payload));
  return {
    version: 1,
    algorithm: 'Ed25519-WebAuthn-PRF',
    keyFingerprint: derivedKey.keyFingerprint,
    publicKeySpki: derivedKey.publicKeySpki,
    payload,
    signature: bytesToB64u(new Uint8Array(sigBuf)),
  };
}

export async function verifyCoSignEnvelope({
  envelope,
  expectedKind = null,
  expectedRefId = null,
  expectedContentHash = null,
  expectedRpId = null,
} = {}) {
  if (!envelope || typeof envelope !== 'object') return { ok: false, reason: 'ENVELOPE_MISSING' };
  if (envelope.version !== 1 || envelope.algorithm !== 'Ed25519-WebAuthn-PRF') {
    return { ok: false, reason: 'UNSUPPORTED_COSIGN_ALG' };
  }
  const p = envelope.payload;
  if (!p || typeof p !== 'object' || p.type !== 'TrustOsPrfCoSignV1' || p.v !== 1) {
    return { ok: false, reason: 'PAYLOAD_INVALID' };
  }
  if (!ALLOWED_KINDS.has(p.kind)) return { ok: false, reason: 'COSIGN_KIND_INVALID' };
  if (!/^[a-f0-9]{64}$/.test(String(p.contentHash || ''))) return { ok: false, reason: 'COSIGN_HASH_INVALID' };
  if (expectedKind && p.kind !== String(expectedKind).toLowerCase()) return { ok: false, reason: 'KIND_MISMATCH' };
  if (expectedRefId && String(p.refId) !== String(expectedRefId)) return { ok: false, reason: 'REF_ID_MISMATCH' };
  if (expectedContentHash && p.contentHash !== String(expectedContentHash).toLowerCase()) return { ok: false, reason: 'CONTENT_HASH_MISMATCH' };
  if (expectedRpId && String(p.rpId).toLowerCase() !== String(expectedRpId).toLowerCase()) return { ok: false, reason: 'RP_ID_MISMATCH' };

  const spki = b64uToBytes(envelope.publicKeySpki);
  if (spki.length !== 44 || !prefixMatches(spki, ED25519_SPKI_PREFIX)) {
    return { ok: false, reason: 'PUBLIC_KEY_INVALID' };
  }
  const sig = b64uToBytes(envelope.signature);
  if (sig.length !== 64) return { ok: false, reason: 'SIGNATURE_LENGTH_INVALID' };

  const fpHash = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', spki));
  const computedFp = bytesToHex(fpHash).slice(0, 16);
  if (String(envelope.keyFingerprint || '').toLowerCase() !== computedFp) {
    return { ok: false, reason: 'FINGERPRINT_MISMATCH' };
  }

  let pubKey;
  try {
    pubKey = await globalThis.crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  } catch {
    return { ok: false, reason: 'PUBLIC_KEY_IMPORT_FAILED' };
  }
  const valid = await globalThis.crypto.subtle.verify('Ed25519', pubKey, sig, buildSigningBytes(p));
  if (!valid) return { ok: false, reason: 'SIGNATURE_INVALID' };

  return {
    ok: true,
    algorithm: 'Ed25519-WebAuthn-PRF',
    keyFingerprint: computedFp,
    kind: p.kind,
    refId: p.refId,
    contentHash: p.contentHash,
    rpId: p.rpId,
    subjectDid: p.subjectDid || null,
    timestampSec: Number(p.timestampSec),
  };
}
