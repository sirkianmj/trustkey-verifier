# TrustKey Verifier (Trust OS Open Verification Kit)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-dfbe6f?style=flat-square&labelColor=0a0a0c)](./LICENSE)
[![Post-Quantum: ML-DSA-65](https://img.shields.io/badge/PQC-FIPS_204_ML--DSA--65-dfbe6f?style=flat-square&labelColor=0a0a0c)](https://trustkey.forgex4.com/.well-known/did.json)
[![Protocol: OpenID4VP 1.0](https://img.shields.io/badge/Protocol-OpenID4VP_1.0_%2B_DCQL-60a5fa?style=flat-square&labelColor=0a0a0c)](https://trustkey.forgex4.com/.well-known/openid4vp-verifier.json)
[![Live Verifier](https://img.shields.io/badge/Live-trustkey.forgex4.com-4ade80?style=flat-square&labelColor=0a0a0c)](https://trustkey.forgex4.com/)

Standalone, zero-dependency verification modules, public trust anchor snapshot, and real signed test vectors for **[Trust OS](https://trustkey.forgex4.com/)** (`@VerifyMeTrustOSBot`).

> **Open-Verifier, Proprietary-Platform Model:** This repository contains the stateless cryptographic verification libraries and public audit vectors under **Apache 2.0** (with trademarks excluded — see [`NOTICE`](./NOTICE)). The hosted Trust OS platform, Telegram Mini App, bot handlers, edge renderer, and billing systems remain proprietary and private.

## Verify in 5 Seconds (Node.js 22+)

```bash
# Offline check: verifies real Ed25519 + 3,309B ML-DSA-65 sample & rejects 1-field tamper
npm run verify-demo

# Live audit: fetches live did.json & /log/entries.json, recomputes Merkle root + hybrid STH
npm run verify-live

# Full unit test suite
npm test
```

## Live Public Endpoints

| Surface | URL |
| :--- | :--- |
| Interactive Verifier & Demo | https://trustkey.forgex4.com/ |
| Public Example Hub | https://trustkey.forgex4.com/@thefounder |
| Transparency Log (Browser-Verified) | https://trustkey.forgex4.com/log |
| Passkey Co-Sign Studio (WebAuthn PRF) | https://trustkey.forgex4.com/cosign |
| DID Document (`did:web`) | https://trustkey.forgex4.com/.well-known/did.json |
| OpenID4VP 1.0 Metadata | https://trustkey.forgex4.com/.well-known/openid4vp-verifier.json |
| W3C Bitstring Status List | https://trustkey.forgex4.com/status/1.json |
| Telegram Bot | https://t.me/VerifyMeTrustOSBot |

## What Is Verified Here

1. **Hybrid Signatures (`lib/pqc.js`, `lib/mldsa_bundle.js`):** Domain-separated `TRUSTKEY-HYBRID-SIGNATURE-V1\0` dual signing (`Ed25519` 64 B + `NIST FIPS 204 ML-DSA-65` 3,309 B). Both signatures must verify against `did.json`.
2. **OpenID4VP 1.0 & RFC 9901 SD-JWT (`lib/oid4vp.js`):** `dcql_query`, `vp_token`, nonce/issuer/expiry checks, `_sd` SHA-256 disclosure digest verification, and prototype-pollution claim filtering.
3. **Carry-Up Merkle Transparency Log (`lib/merkle_log.js`, `scripts/verify-demo.mjs`):** `0x00` leaf / `0x01` internal node hashing, odd-node carry-up promotion, and hybrid STH verification against the live DID anchor.
4. **Perceptual `dHash` (`lib/phash.js`):** 64-bit box-sampled visual fingerprint diagnostic for lossy JPEG/WebP previews where messaging apps strip pixel-level `TKLSB1` PNG watermarks.
5. **WebAuthn Level 3 PRF Co-Signing (`lib/webauthn_prf.js`):** Deterministic `HKDF-SHA256` derivation of an in-memory `Ed25519` key (`TRUSTKEY-PRF-COSIGN-V1\0`) with transient buffer zeroing and offline envelope verification.

## Documented Trust Assumptions & Limits

- **Single issuer anchor:** Issuance initially relies on `did:web:trustkey.forgex4.com`. This risk is mitigated — not eliminated — by the public browser-verified transparency log (`/log`), hybrid STH signatures, and user-owned WebAuthn PRF co-signatures (`/cosign`).
- **Key pinning:** In offline verification, relying parties should expect and pin the known issuer DID/key ID out of band rather than trusting an arbitrary key embedded in a token.
- **Lossy image compression:** Standard Telegram photo previews recompress pixels and remove `TKLSB1` watermarks; only intact lossless PNG documents carry cryptographic pixel seals.
- **WebView limits:** WebAuthn PRF co-signing requires a modern system browser (Safari, Chrome, Edge, Firefox) rather than embedded Telegram WebViews.

## Repository Contents

- `lib/` — Isomorphic verification modules (zero platform SDK dependencies)
- `did/did.json` — Snapshot of the public hybrid verification key (`did:web:trustkey.forgex4.com`)
- `samples/sample-sdjwt.json` — Real issuer-signed credential vs. 1-field forged copy
- `scripts/verify-demo.mjs` — Offline & `--live` audit runner
- `test/verifier.test.mjs` — Node built-in test runner checks

## License & Trademarks

- Code in this verifier repository: **Apache License 2.0** ([`LICENSE`](./LICENSE))
- Trademarks & proprietary platform notice: [`NOTICE`](./NOTICE)
- Security disclosures: [`SECURITY.md`](./SECURITY.md)
