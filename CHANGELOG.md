# Changelog

## 1.0.0 - 2026-12-21
- First release: decode a JWT's header and payload as formatted JSON, offline.
- Claims table with local and UTC times and status (expired, valid for, not valid yet), plus a clock skew note.
- Optional signature check: HS256/384/512 (secret as text or Base64), RS256/384/512 and PS256/384/512 (PEM public key). ES* and other algorithms are reported as not supported.
- Red warning for alg "none"; encrypted tokens (JWE) are detected and explained.
- Accepts "Bearer" prefixes, quotes and surrounding whitespace; strict Base64URL; 1 MB input limit.
- Follows the Windows light or dark mode setting.
