// tgcloud/lib/oid4vp.js
// Trust OS v4.3.0 — OpenID4VP 1.0 (DCQL + vp_token) Builder & Hybrid Ed25519+ML-DSA-65 Verifier.
// Zero 'sdk' imports so it executes identically in Node 24, browsers, and tgcloud isolates.

import { verifyHybridMessage } from './pqc.js';

const DEFAULT_ISSUER_DID = 'did:web:trustkey.forgex4.com';

function b64uToBytes(s) {
  const clean = String(s || '').trim().replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/');
  if (!clean) return new Uint8Array(0);
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(clean + '='.repeat((4 - (clean.length % 4)) % 4), 'base64'));
  }
  const bin = atob(clean + '='.repeat((4 - (clean.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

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

function decodeB64uJson(seg) {
  return JSON.parse(new TextDecoder().decode(b64uToBytes(seg)));
}

async function sha256B64uAscii(str) {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return bytesToB64u(new Uint8Array(digest));
}

export function buildDcqlQuery({
  id = 'trustos_identity',
  format = 'dc+sd-jwt',
  claimPaths = [['sub'], ['tier'], ['trustIndex']],
  trustedIssuers = [DEFAULT_ISSUER_DID],
} = {}) {
  const cleanId = String(id || 'trustos_identity').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 64) || 'trustos_identity';
  const claims = Array.isArray(claimPaths)
    ? claimPaths
        .filter((p) => Array.isArray(p) && p.length > 0)
        .slice(0, 20)
        .map((path) => ({ path: path.map((seg) => String(seg).slice(0, 48)) }))
    : [];
  return {
    credentials: [
      {
        id: cleanId,
        format: String(format || 'dc+sd-jwt'),
        meta: {
          vct_values: ['TrustKeyIdentityPassportV2', 'https://trustkey.tgcloud.ai/contexts/v1'],
          ...(Array.isArray(trustedIssuers) && trustedIssuers.length > 0 ? { trusted_issuers: trustedIssuers } : {}),
        },
        ...(claims.length > 0 ? { claims } : {}),
      },
    ],
  };
}

export function buildOpenId4VpAuthRequest({
  clientId = DEFAULT_ISSUER_DID,
  responseUri = 'https://trustkey.forgex4.com/oid4vp/verify',
  nonce,
  state,
  dcqlQuery = null,
  claimPaths = null,
} = {}) {
  if (!nonce || String(nonce).length < 8) {
    throw new Error('OID4VP_NONCE_INVALID');
  }
  if (!state || String(state).length < 8) {
    throw new Error('OID4VP_STATE_INVALID');
  }
  const query = dcqlQuery || buildDcqlQuery(claimPaths ? { claimPaths } : {});
  return {
    response_type: 'vp_token',
    response_mode: 'direct_post',
    client_id: String(clientId),
    response_uri: String(responseUri),
    nonce: String(nonce),
    state: String(state),
    dcql_query: query,
    vp_formats_supported: {
      'dc+sd-jwt': {
        'sd-jwt_alg_values': ['Ed25519+ML-DSA-65'],
        'kb-jwt_alg_values': ['Ed25519'],
      },
    },
  };
}

export function parseVpToken(vpToken, expectedQueryId = null) {
  let obj = vpToken;
  if (typeof obj === 'string') {
    const trimmed = obj.trim();
    if (!trimmed) return { ok: false, reason: 'VP_TOKEN_EMPTY' };
    if (trimmed.startsWith('{')) {
      try { obj = JSON.parse(trimmed); } catch { return { ok: false, reason: 'VP_TOKEN_MALFORMED_JSON' }; }
    } else {
      return { ok: true, queryId: expectedQueryId || 'trustos_identity', sdJwt: trimmed };
    }
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
    return { ok: false, reason: 'VP_TOKEN_INVALID_TYPE' };
  }
  const keys = Object.keys(obj);
  if (keys.length === 0) return { ok: false, reason: 'VP_TOKEN_EMPTY_MAP' };
  const queryId = expectedQueryId ? String(expectedQueryId) : keys[0];
  if (!(queryId in obj)) return { ok: false, reason: 'DCQL_QUERY_ID_MISMATCH' };
  const entry = obj[queryId];
  const sdJwt = Array.isArray(entry) ? String(entry[0] || '').trim() : String(entry || '').trim();
  if (!sdJwt) return { ok: false, reason: 'VP_TOKEN_CREDENTIAL_MISSING' };
  return { ok: true, queryId, sdJwt };
}

export async function verifySdJwtDisclosures(payload, disclosures = []) {
  const disclosedClaims = {};
  if (!Array.isArray(disclosures) || disclosures.length === 0) {
    return { ok: true, disclosedClaims, digestChecked: false };
  }
  const sdList = Array.isArray(payload?._sd) ? new Set(payload._sd.map(String)) : null;
  for (const rawDisc of disclosures) {
    let parsed;
    try { parsed = decodeB64uJson(rawDisc); } catch { return { ok: false, reason: 'DISCLOSURE_MALFORMED' }; }
    if (!Array.isArray(parsed) || parsed.length < 3) {
      return { ok: false, reason: 'DISCLOSURE_INVALID_TUPLE' };
    }
    if (sdList) {
      const digest = await sha256B64uAscii(rawDisc);
      if (!sdList.has(digest)) {
        return { ok: false, reason: 'DISCLOSURE_DIGEST_MISMATCH' };
      }
    }
    const claimName = String(parsed[1]);
    if (claimName && claimName !== '__proto__' && claimName !== 'constructor' && claimName !== 'prototype') {
      disclosedClaims[claimName] = parsed[2];
    }
  }
  return { ok: true, disclosedClaims, digestChecked: Boolean(sdList) };
}

export async function verifyOpenId4VpPresentation({
  vpToken,
  expectedQueryId = null,
  expectedNonce = null,
  expectedIssuer = DEFAULT_ISSUER_DID,
  didDoc = null,
  issuerKeySet = null,
  requireNonce = false,
  nowSec = Math.floor(Date.now() / 1000),
} = {}) {
  const parsedToken = parseVpToken(vpToken, expectedQueryId);
  if (!parsedToken.ok) return { ok: false, reason: parsedToken.reason };

  const segments = parsedToken.sdJwt.split('~').filter((s) => s.length > 0);
  const compactJwt = segments[0] || '';
  const disclosures = segments.slice(1).filter((seg) => !seg.includes('.'));
  const jwtParts = compactJwt.split('.');
  if (jwtParts.length !== 3) return { ok: false, reason: 'JWT_MALFORMED' };

  let header, payload, sigEnv;
  try {
    header = decodeB64uJson(jwtParts[0]);
    payload = decodeB64uJson(jwtParts[1]);
    sigEnv = decodeB64uJson(jwtParts[2]);
  } catch {
    return { ok: false, reason: 'JWT_DECODE_ERROR' };
  }

  if (header?.alg !== 'Ed25519+ML-DSA-65' || sigEnv?.alg !== 'Ed25519+ML-DSA-65') {
    return { ok: false, reason: 'UNSUPPORTED_ALG' };
  }
  const issuer = String(payload?.iss || payload?.issuer || '');
  if (expectedIssuer && issuer !== expectedIssuer) {
    return { ok: false, reason: 'ISSUER_MISMATCH' };
  }
  if (payload?.exp !== undefined && Number(payload.exp) <= Number(nowSec)) {
    return { ok: false, reason: 'CREDENTIAL_EXPIRED' };
  }
  if (payload?.validUntil) {
    const vu = Math.floor(Date.parse(String(payload.validUntil)) / 1000);
    if (Number.isFinite(vu) && vu <= Number(nowSec)) {
      return { ok: false, reason: 'CREDENTIAL_EXPIRED' };
    }
  }
  if (expectedNonce) {
    if (!payload?.nonce) {
      if (requireNonce) return { ok: false, reason: 'NONCE_MISSING' };
    } else if (String(payload.nonce) !== String(expectedNonce)) {
      return { ok: false, reason: 'NONCE_MISMATCH' };
    }
  }

  let edPubKey = null;
  let mlPubBytes = null;
  if (issuerKeySet?.ed25519PublicKey && issuerKeySet?.mlDsa65PublicKey) {
    if (header.kid && issuerKeySet.keyId && header.kid !== issuerKeySet.keyId) {
      return { ok: false, reason: 'UNKNOWN_KEY_ID' };
    }
    edPubKey = issuerKeySet.ed25519PublicKey;
    mlPubBytes = issuerKeySet.mlDsa65PublicKey;
  } else if (didDoc && Array.isArray(didDoc.verificationMethod)) {
    const vm = didDoc.verificationMethod.find((m) => String(m.id || '').endsWith(`#${header.kid}`));
    if (!vm || !vm.ed25519PublicKeySpki || !vm.mlDsa65PublicKeyBase64Url) {
      return { ok: false, reason: 'UNKNOWN_KEY_ID' };
    }
    edPubKey = await globalThis.crypto.subtle.importKey(
      'spki',
      b64uToBytes(vm.ed25519PublicKeySpki),
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    mlPubBytes = b64uToBytes(vm.mlDsa65PublicKeyBase64Url);
  } else {
    return { ok: false, reason: 'VERIFICATION_KEY_UNAVAILABLE' };
  }

  const sigObj = {
    algorithm: sigEnv.alg,
    version: sigEnv.v,
    ed25519Signature: b64uToBytes(sigEnv.ed25519),
    mlDsa65Signature: b64uToBytes(sigEnv.mldsa65),
  };
  const hybridOk = await verifyHybridMessage(`${jwtParts[0]}.${jwtParts[1]}`, sigObj, edPubKey, mlPubBytes);
  if (!hybridOk) return { ok: false, reason: 'HYBRID_SIGNATURE_INVALID' };

  const discRes = await verifySdJwtDisclosures(payload, disclosures);
  if (!discRes.ok) return { ok: false, reason: discRes.reason };

  return {
    ok: true,
    protocol: 'OpenID4VP-1.0',
    queryId: parsedToken.queryId,
    keyId: header.kid,
    issuer,
    subject: payload.sub || payload.credentialSubject?.id || null,
    hybridVerified: true,
    algorithm: 'Ed25519+ML-DSA-65',
    mlDsa65SignatureBytes: sigObj.mlDsa65Signature.length,
    disclosedClaims: discRes.disclosedClaims,
    disclosuresDigestChecked: discRes.digestChecked,
    claims: payload,
  };
}
