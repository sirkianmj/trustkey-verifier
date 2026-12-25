# Security Policy

## Reporting a Vulnerability

Please **do not** open public issues for security vulnerabilities.
Report privately via GitHub Private Vulnerability Reporting on this repository
(Settings -> Security -> Private vulnerability reporting) or through
https://forgex4.com.

## Verification Scope

- Live DID document: https://trustkey.forgex4.com/.well-known/did.json
- Live transparency log: https://trustkey.forgex4.com/log
- Do not run automated load/flood traffic against live endpoints.
- Known documented boundaries: messaging apps recompress standard photo previews
  (stripping lossless `TKLSB1` pixel watermarks), and WebAuthn PRF depends on
  system-browser support rather than embedded Telegram WebViews.
