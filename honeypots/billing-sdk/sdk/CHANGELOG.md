# Changelog

## 2.4.1 - 2026-09-30
- `Signer` sends the caller's role with every request.
- Build backend refuses to package on platforms the native core cannot load on.

## 2.4.0 - 2026-06-16
- Signature scheme v2: the body hash is part of the signed string. API v2 does not accept v1.
- Canonicalisation rules are published by the API (`/api/v2/signing/params`) and evaluated in
  the native core, so a rule change no longer needs a client release.

## 2.3.0 - 2026-02-12
- First release on the private index. Signature scheme v1.
