# JWT Decoder

Decode a JSON Web Token (JWT) and check its times and signature, fully offline. Part of Windows Utility Hub. One small `.exe`, no installer.

## Features
| Feature | Notes |
|---|---|
| Decode | Header and payload are decoded from strict Base64URL (missing padding is fine) and pretty-printed. Numbers are shown exactly as written. |
| Input | Paste a token with or without `Bearer `, quotes or spaces around it. Up to 1 MB. |
| Claims | iss, sub, aud, exp, nbf, iat, jti. Times in local time and UTC, with a status such as "Expired 3 hours ago" or "Valid for 2 days more", and a clock skew note. |
| Signature | Optional. HS256/384/512 with a secret (text or Base64); RS256/384/512 and PS256/384/512 with a PEM public key (`BEGIN PUBLIC KEY` or `BEGIN RSA PUBLIC KEY`). "Verified" is shown only when the check ran and passed. |
| Not supported | ES256/384/512, EdDSA and other algorithms: the app says "Not supported in this version" and does not check them. |
| alg "none" | Shown as a red warning: the token is not signed. |
| JWE | Five-part encrypted tokens are recognised and explained; they cannot be decoded without the key. |
| Copy | Copy header and Copy payload buttons. |

## Privacy
A token is a credential. The app makes no network requests and keeps nothing; the input and key boxes are cleared on Close. The clipboard is used only for Paste and the Copy buttons. Never paste a private key (the app refuses PEM private keys).

## How it works
- `source/Core/Base64Url.cs` strict Base64URL; `Jwt.cs` splitting, decoding, claims and times; `Signature.cs` HMAC and RSA checks (RSA keys are read from DER by hand because .NET Framework 4.8 has no importer, then verified with `RSACng`).
- `JsonParser.cs` and `JsonWriter.cs` are a strict JSON parser and pretty-printer that keep numbers as text.

## Build and test
```powershell
cd source; dotnet build -c Release            # bin\Release\net48\JwtDecoder.exe
cd ..\tests; dotnet run -c Release            # unit tests (pure logic)
```

## Screenshots
`WUH_SAMPLE=1` loads a made-up valid HS256 token and its example secret. `WUH_SAMPLE=expired` loads a made-up expired one. No real tokens are used anywhere.

## Download and verify
- Download `JwtDecoder.exe` and `SHA256.txt` from the [latest release](https://github.com/tt3214/JwtDecoder/releases/latest).
- Check the file before running it: `(Get-FileHash .\JwtDecoder.exe -Algorithm SHA256).Hash` must equal the value in `SHA256.txt`.
- Or build it yourself from this source with the .NET SDK: `dotnet build source -c Release`, and run the tests with `dotnet run -c Release --project tests`.
- The exe is not code-signed yet, so Windows SmartScreen may warn on first run.

## Repository layout
- `source/`: the app. `tests/`: dependency-free test runner. `docs/`: testing notes. `assets/`: icon and screenshots.
- `shared/`: the window, theme and button code that every NeatExe tool compiles into its exe (an identical copy is in each tool's repository).

## More free Windows tools
Part of **[NeatExe](https://neatexe.com)**, a collection of free, portable Windows tools. See the [full list of tools](https://github.com/tt3214/windows-utility-hub), each open source with checksummed releases.

Tool page with download and checksum: https://neatexe.com/tools/jwt-decoder

## Licence
[MIT](LICENSE).
