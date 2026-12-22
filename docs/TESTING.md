# JWT Decoder: testing record

Only results that were actually observed are recorded here.

## Environment
| | |
|---|---|
| OS | Windows 11 Home 26H2 (build 26300) |
| Date | 2026-12-21 |
| Rights | Standard (not elevated) process |

## Automated tests
`cd tests; dotnet run -c Release`: 30 test groups passed, 0 failed. Pure logic only. The clipboard, files and windows are not used. Tokens are generated inside the tests (HMAC with .NET, RSA with a key generated in the test), apart from the public RFC 7519 / 7515 example token.
- RFC 7519 example decoded (including its CRLF header) and verified with the RFC 7515 key.
- Cleaning: Bearer, Authorization header, quotes, whitespace, line breaks.
- HS256/384/512, RS256/384/512, PS256/384/512: verified, wrong key, tampered payload, RS token read as PS; Base64 secrets (standard, URL-safe, unpadded); PKCS#1 and bare Base64 keys.
- Key errors: private key (refused), certificate, garbage, truncated, wrong key type. ES*, EdDSA and unknown algorithms reported as not supported. alg none (any case) reported as unsigned. HS/RS algorithm-confusion cases.
- JWE detection; claims (aud arrays, missing claims, non-string values, long values); times (expired, valid, not yet valid, issued, fractional, negative, out of range, milliseconds, strings, null, year 9999); time summary; wording.
- Base64URL: every length 0-11, padding right and wrong, invalid characters with position, standard-Base64 hint. Malformed tokens (twenty shapes), header/payload errors, non-object, non-JSON and binary payloads.
- Huge input (over 1 MB refused, just under decoded in time), 5000-level nesting, 3000 fuzzed tokens never throw, sample tokens.

## Manual checks
- [x] The release exe was started with `WUH_SAMPLE=1` and `WUH_SAMPLE=expired` (made-up tokens), in light and dark mode: decoded header and payload, claims with times and status, and "Signature verified" for the sample secret all showed without clipped text (2026-12-21).
- [x] Release exe: 103936 bytes, Microsoft Defender found no threats.

## Not tested
- [ ] Paste, Clear, Copy header and Copy payload in the real window (the clipboard was not used).
- [ ] That the boxes are really empty after Close (the code clears them; it cannot be observed after the window is gone).
- [ ] Typing a token and keys by hand in the real window; the RSA/PS path in the window (logic is unit tested).
- [ ] Real tokens from identity providers (Azure AD, Auth0, Google, Keycloak) and their public keys.
- [ ] ES256/384/512 and EdDSA signatures: not supported in this version.
- [ ] The 15-second refresh of the times while a token stays open.
- [ ] Keyboard-only use and screen readers.
- [ ] Windows 10. High DPI (150 % and above).
