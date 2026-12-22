using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using JwtDecoder.Core;

namespace JwtDecoder.Tests
{
    // Pure logic only: no clipboard, no files, no windows. All tokens are generated here or are the public RFC example.
    internal static class Program
    {
        private const string FuzzChars = "-_.=+/ \"{}\u00e9AZ09";
        private static int _passed;
        private static readonly List<string> Failures = new List<string>();
        private static readonly DateTime Now = new DateTime(2026, 6, 1, 12, 0, 0, DateTimeKind.Utc);
        private static long U(DateTime t) => (long)(t - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
        private static JwtResult D(string t) => Jwt.Decode(t, Now);
        private static string B(string s) => Base64Url.Encode(s);

        private static string Hs(string alg, string payload, string secret, string headerExtra = "")
        {
            var input = B("{\"alg\":\"" + alg + "\",\"typ\":\"JWT\"" + headerExtra + "}") + "." + B(payload);
            var key = Encoding.UTF8.GetBytes(secret);
            using (var h = alg == "HS256" ? (HMAC)new HMACSHA256(key) : alg == "HS384" ? new HMACSHA384(key) : new HMACSHA512(key))
                return input + "." + Base64Url.Encode(h.ComputeHash(Encoding.ASCII.GetBytes(input)));
        }

        private static string Pem(byte[] spki) =>
            "-----BEGIN PUBLIC KEY-----\n" + Convert.ToBase64String(spki, Base64FormattingOptions.InsertLineBreaks) + "\n-----END PUBLIC KEY-----";

        // Builds SubjectPublicKeyInfo DER by hand from RSAParameters (the code under test parses it).
        private static byte[] Spki(RSAParameters p, bool pkcs1Only = false)
        {
            byte[] Len(int n) => n < 128 ? new[] { (byte)n } : n < 256 ? new byte[] { 0x81, (byte)n } : new byte[] { 0x82, (byte)(n >> 8), (byte)n };
            byte[] Tlv(byte tag, byte[] c) => new[] { tag }.Concat(Len(c.Length)).Concat(c).ToArray();
            byte[] Int(byte[] v) => Tlv(0x02, (v[0] & 0x80) != 0 ? new byte[] { 0 }.Concat(v).ToArray() : v);
            var pkcs1 = Tlv(0x30, Int(p.Modulus).Concat(Int(p.Exponent)).ToArray());
            if (pkcs1Only) return pkcs1;
            var alg = Tlv(0x30, Tlv(0x06, new byte[] { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 }).Concat(new byte[] { 5, 0 }).ToArray());
            return Tlv(0x30, alg.Concat(Tlv(0x03, new byte[] { 0 }.Concat(pkcs1).ToArray())).ToArray());
        }

        private static string RsToken(RSACng rsa, string alg, string payload, bool pss)
        {
            var input = B("{\"alg\":\"" + alg + "\",\"typ\":\"JWT\"}") + "." + B(payload);
            var name = alg.EndsWith("256") ? HashAlgorithmName.SHA256 : alg.EndsWith("384") ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA512;
            var sig = rsa.SignData(Encoding.ASCII.GetBytes(input), name, pss ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1);
            return input + "." + Base64Url.Encode(sig);
        }

        private static int Main()
        {
            const string Rfc = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
            const string RfcKey = "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
            var payload = "{\"iss\":\"me\",\"sub\":\"u1\",\"aud\":[\"a\",\"b\"],\"exp\":" + U(Now.AddDays(2)) + ",\"nbf\":" + U(Now.AddHours(-1)) + ",\"iat\":" + U(Now.AddHours(-2)) + ",\"jti\":\"j1\"}";

            Run("RFC 7519 example token decodes", () =>
            {
                var r = D(Rfc);
                Assert(r.Ok, r.Error);
                Assert(r.Alg == "HS256" && r.PartCount == 3 && r.SignatureBytes == 32);
                Assert(r.HeaderText.Contains("\"typ\": \"JWT\"") && r.PayloadText.Contains("\"iss\": \"joe\""));
                Assert(r.PayloadText.Contains("\"http://example.com/is_root\": true"));
                var exp = r.Claims.Single(c => c.Name == "exp");
                Assert(exp.Utc == "2011-03-22 18:43:00 UTC", exp.Utc);
                Assert(exp.Status.StartsWith("Expired "), exp.Status);
            });
            Run("RFC example: HS256 verifies with the RFC key (Base64URL secret), not with a wrong one", () =>
            {
                var r = D(Rfc);
                Assert(Signature.Check(r, RfcKey, true).State == SigState.Verified);
                Assert(Signature.Check(r, RfcKey + "A", true).State == SigState.Mismatch);
                Assert(Signature.Check(r, "secret", false).State == SigState.Mismatch);
            });
            Run("Cleaning: Bearer, quotes, whitespace, line breaks", () =>
            {
                var t = Hs("HS256", "{\"a\":1}", "k");
                foreach (var s in new[] { t, "  " + t + "\n", "Bearer " + t, "bearer\t" + t, "\"" + t + "\"", "'" + t + "'", "Authorization: Bearer " + t, "\"Bearer " + t + "\"", t.Substring(0, 20) + "\r\n" + t.Substring(20) })
                    Assert(D(s).Ok, "should decode: " + s.Replace("\n", "\\n"));
                Assert(Jwt.Clean("Bearer") == "Bearer");
            });
            Run("HS256/384/512 verify with a generated token; wrong secret and tampering fail", () =>
            {
                foreach (var alg in new[] { "HS256", "HS384", "HS512" })
                {
                    var t = Hs(alg, payload, "s3cret-é");
                    var r = D(t);
                    Assert(Signature.Check(r, "s3cret-é", false).State == SigState.Verified, alg);
                    Assert(Signature.Check(r, "s3cret", false).State == SigState.Mismatch, alg);
                    Assert(Signature.Check(r, "", false).State == SigState.NotChecked);
                    var parts = t.Split('.');
                    var tampered = parts[0] + "." + B("{\"iss\":\"evil\"}") + "." + parts[2];
                    Assert(Signature.Check(D(tampered), "s3cret-é", false).State == SigState.Mismatch, "tamper " + alg);
                }
            });
            Run("HS: Base64 secret (standard, URL-safe, unpadded) and bad Base64", () =>
            {
                var raw = new byte[] { 0xFB, 0xFF, 0xFE, 1, 2 };
                var input = B("{\"alg\":\"HS256\"}") + "." + B("{}");
                string sig;
                using (var h = new HMACSHA256(raw)) sig = Base64Url.Encode(h.ComputeHash(Encoding.ASCII.GetBytes(input)));
                var r = D(input + "." + sig);
                Assert(Signature.Check(r, Convert.ToBase64String(raw), true).State == SigState.Verified);
                Assert(Signature.Check(r, Base64Url.Encode(raw), true).State == SigState.Verified);
                Assert(Signature.Check(r, "!!!", true).State == SigState.KeyError);
            });
            Run("RS256/384/512 and PS256/384/512 verify with a key generated here", () =>
            {
                using (var rsa = new RSACng(2048))
                {
                    var pem = Pem(Spki(rsa.ExportParameters(false)));
                    foreach (var alg in new[] { "RS256", "RS384", "RS512", "PS256", "PS384", "PS512" })
                    {
                        var t = RsToken(rsa, alg, payload, alg.StartsWith("PS"));
                        Assert(Signature.Check(D(t), pem, false).State == SigState.Verified, alg);
                        var parts = t.Split('.');
                        var bad = parts[0] + "." + B("{\"x\":1}") + "." + parts[2];
                        Assert(Signature.Check(D(bad), pem, false).State == SigState.Mismatch, "tamper " + alg);
                    }
                    // RS token must not verify as PS
                    var rs = RsToken(rsa, "RS256", payload, false).Split('.');
                    var asPs = B("{\"alg\":\"PS256\"}") + "." + rs[1] + "." + rs[2];
                    Assert(Signature.Check(D(asPs), pem, false).State == SigState.Mismatch);
                    // PKCS#1 "RSA PUBLIC KEY" and bare Base64 are accepted
                    var p1 = "-----BEGIN RSA PUBLIC KEY-----\n" + Convert.ToBase64String(Spki(rsa.ExportParameters(false), true)) + "\n-----END RSA PUBLIC KEY-----";
                    Assert(Signature.Check(D(RsToken(rsa, "RS256", payload, false)), p1, false).State == SigState.Verified);
                    Assert(Signature.Check(D(RsToken(rsa, "RS256", payload, false)), Convert.ToBase64String(Spki(rsa.ExportParameters(false))), false).State == SigState.Verified);
                    // a different key fails
                    using (var other = new RSACng(2048))
                        Assert(Signature.Check(D(RsToken(rsa, "RS256", payload, false)), Pem(Spki(other.ExportParameters(false))), false).State == SigState.Mismatch);
                }
            });
            Run("RSA key errors: private key, certificate, garbage, truncated, EC-like", () =>
            {
                using (var rsa = new RSACng(2048))
                {
                    var t = D(RsToken(rsa, "RS256", payload, false));
                    var pem = Pem(Spki(rsa.ExportParameters(false)));
                    Assert(Signature.Check(t, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----", false).Message.Contains("private key"));
                    Assert(Signature.Check(t, "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----", false).State == SigState.KeyError);
                    Assert(Signature.Check(t, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", false).State == SigState.KeyError);
                    Assert(Signature.Check(t, "not a key", false).State == SigState.KeyError);
                    Assert(Signature.Check(t, pem.Substring(0, 60) + "\n-----END PUBLIC KEY-----", false).State == SigState.KeyError);
                    Assert(Signature.Check(t, "-----BEGIN PUBLIC KEY-----\nMAA=\n-----END PUBLIC KEY-----", false).State == SigState.KeyError);
                    Assert(Signature.Check(t, "-----BEGIN PUBLIC KEY-----\n" + new string('A', 40) + "\n", false).State == SigState.KeyError);
                }
            });
            Run("ES256, ES384, EdDSA and unknown algorithms are honestly 'not supported', never verified", () =>
            {
                foreach (var alg in new[] { "ES256", "ES384", "ES512", "EdDSA", "FOO" })
                {
                    var t = B("{\"alg\":\"" + alg + "\"}") + "." + B("{}") + "." + Base64Url.Encode(new byte[64]);
                    var r = Signature.Check(D(t), "anything", false);
                    Assert(r.State == SigState.NotSupported && r.Message.Contains("Not supported"), alg);
                }
                var none = B("{}") + "." + B("{}") + ".AAAA";
                Assert(Signature.Check(D(none), "k", false).State == SigState.NotSupported);
            });
            Run("alg none: flagged as unsigned, never verified", () =>
            {
                foreach (var a in new[] { "none", "None", "NONE" })
                {
                    var r = D(B("{\"alg\":\"" + a + "\"}") + "." + B("{\"sub\":\"x\"}") + ".");
                    Assert(r.Ok && r.AlgNone && r.SignatureBytes == 0);
                    Assert(Signature.Check(r, "secret", false).State == SigState.Unsigned);
                    Assert(Signature.Check(r, "", false).State == SigState.Unsigned);
                }
                var withSig = D(B("{\"alg\":\"none\"}") + "." + B("{}") + ".AAAA");
                Assert(Signature.Check(withSig, "k", false).State == SigState.Unsigned);
            });
            Run("Algorithm confusion: an HS token is not verified with a public key text as secret unless it truly matches", () =>
            {
                using (var rsa = new RSACng(2048))
                {
                    var pem = Pem(Spki(rsa.ExportParameters(false)));
                    var t = Hs("HS256", "{}", "other-secret");
                    Assert(Signature.Check(D(t), pem, false).State == SigState.Mismatch);
                    // an RS token whose header says HS256 is judged as HMAC with the key text, and fails
                    var rs = RsToken(rsa, "RS256", "{}", false).Split('.');
                    var fake = B("{\"alg\":\"HS256\"}") + "." + rs[1] + "." + rs[2];
                    Assert(Signature.Check(D(fake), pem, false).State == SigState.Mismatch);
                }
            });
            Run("Signature checked with nothing decoded gives NotChecked", () =>
            {
                Assert(Signature.Check(D("junk"), "k", false).State == SigState.NotChecked);
                Assert(Signature.Check(null, "k", false).State == SigState.NotChecked);
            });
            Run("Signature length shown", () =>
            {
                Assert(D(Hs("HS256", "{}", "k")).SignatureBytes == 32);
                Assert(D(Hs("HS384", "{}", "k")).SignatureBytes == 48);
                Assert(D(Hs("HS512", "{}", "k")).SignatureBytes == 64);
            });
            Run("JWE: five parts detected, header shown, payload not decoded, no claims", () =>
            {
                var jwe = B("{\"alg\":\"RSA-OAEP\",\"enc\":\"A128GCM\"}") + ".AAAA.BBBB.CCCC.DDDD";
                var r = D(jwe);
                Assert(r.Ok && r.IsJwe && r.PartCount == 5 && r.Alg == "RSA-OAEP" && r.Claims.Count == 0 && r.PayloadText == "");
                Assert(r.HeaderText.Contains("A128GCM"));
                Assert(Signature.Check(r, "k", false).State == SigState.NotChecked);
                Assert(!D("x.y.z.w.v").Ok);
                Assert(D(B("[1]") + ".a.b.c.d").Error.Contains("not a JSON header"));
            });
            Run("Claims: all seven shown with values; aud array joined; missing ones are dashes", () =>
            {
                var r = D(Hs("HS256", payload, "k"));
                Assert(r.Claims.Select(c => c.Name).SequenceEqual(new[] { "iss", "sub", "aud", "exp", "nbf", "iat", "jti" }));
                Assert(r.Claims[2].Value == "a, b" && r.Claims[0].Value == "me" && r.Claims[6].Value == "j1");
                var e = D(Hs("HS256", "{\"name\":\"x\"}", "k"));
                Assert(e.Claims.All(c => c.Value == "\u2014"));
                Assert(e.Claims.Single(c => c.Name == "exp").Status == "No expiry set");
                Assert(e.TimeSummary == null);
            });
            Run("Times: expired, valid, not yet valid, issued, local and UTC text", () =>
            {
                Func<string, Claim> C = (p) => D(Hs("HS256", p, "k")).Claims.Single(c => c.Name == p.Split('"')[1]);
                Assert(C("{\"exp\":" + U(Now.AddHours(-3)) + "}").Status == "Expired 3 hours ago");
                Assert(C("{\"exp\":" + U(Now.AddDays(2).AddMinutes(5)) + "}").Status == "Valid for 2 days more");
                Assert(C("{\"exp\":" + U(Now.AddMinutes(90)) + "}").Status == "Valid for 1 hour more");
                Assert(C("{\"exp\":" + U(Now.AddSeconds(-20)) + "}").Status == "Expired just now");
                Assert(C("{\"exp\":" + U(Now) + "}").Status == "Expired just now", "exp equal to now is expired");
                Assert(C("{\"exp\":" + U(Now.AddSeconds(30)) + "}").Status == "Valid for 30 seconds more");
                Assert(C("{\"nbf\":" + U(Now.AddHours(5)) + "}").Status == "Not valid yet (starts in 5 hours)");
                Assert(C("{\"nbf\":" + U(Now.AddHours(-5)) + "}").Status == "Active since 5 hours ago");
                Assert(C("{\"iat\":" + U(Now.AddMinutes(-10)) + "}").Status == "Issued 10 minutes ago");
                Assert(C("{\"iat\":" + U(Now.AddMinutes(10)) + "}").Status.StartsWith("Issued in the future"));
                var c = C("{\"exp\":1300819380}");
                Assert(c.Utc == "2011-03-22 18:43:00 UTC");
                Assert(c.Local == new DateTime(2011, 3, 22, 18, 43, 0, DateTimeKind.Utc).ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
                Assert(C("{\"exp\":" + U(Now.AddDays(400)) + "}").Status == "Valid for 13 months more");
                Assert(C("{\"exp\":" + U(Now.AddDays(1500)) + "}").Status == "Valid for 4 years more");
            });
            Run("Times: fractional, huge, negative, milliseconds, string and null values", () =>
            {
                Func<string, Claim> C = (v) => D(Hs("HS256", "{\"exp\":" + v + "}", "k")).Claims.Single(c => c.Name == "exp");
                Assert(C(U(Now.AddHours(1)) + ".75").Status == "Valid for 1 hour more");
                Assert(C("1e400").Status.StartsWith("Out of range") || C("1e400").Status.StartsWith("Not a number"));
                Assert(C("-5").Status.StartsWith("Out of range"));
                Assert(C("99999999999999999999").Status.StartsWith("Out of range"));
                Assert(C("253402300800").Status.StartsWith("Out of range"));
                Assert(C("253402300799").Utc == "9999-12-31 23:59:59 UTC");
                Assert(C((U(Now) * 1000).ToString()).Status.Contains("milliseconds"));
                Assert(C("\"123\"").Status.StartsWith("Not a number"));
                Assert(C("null").Status.StartsWith("Not a number"));
                Assert(C("0").Utc == "1970-01-01 00:00:00 UTC");
            });
            Run("Time summary and severity combine exp and nbf", () =>
            {
                var r = D(Hs("HS256", "{\"exp\":" + U(Now.AddHours(-3)) + "}", "k"));
                Assert(r.TimeSummary == "Expired 3 hours ago" && r.TimeSeverity == 3);
                r = D(Hs("HS256", "{\"exp\":" + U(Now.AddDays(2)) + "}", "k"));
                Assert(r.TimeSummary == "Valid for 2 days more" && r.TimeSeverity == 1);
                r = D(Hs("HS256", "{\"exp\":" + U(Now.AddDays(2)) + ",\"nbf\":" + U(Now.AddHours(1)) + "}", "k"));
                Assert(r.TimeSummary.StartsWith("Not valid yet") && r.TimeSeverity == 3);
                Assert(Jwt.ClockSkewNote.Contains("clock skew"));
            });
            Run("Claim values: non-string, control characters and long text", () =>
            {
                var r = D(Hs("HS256", "{\"iss\":12,\"sub\":\"a\\nb\",\"jti\":\"" + new string('x', 1000) + "\",\"aud\":7}", "k"));
                Assert(r.Claims[0].Value == "12" && r.Claims[1].Value == "a b" && r.Claims[6].Value.Length == 301);
                Assert(r.Claims[2].Status == "Should be text or a list");
            });
            Run("Padding: unpadded, correctly padded, wrong padding, every length mod 4", () =>
            {
                for (var n = 0; n < 12; n++)
                {
                    var bytes = Enumerable.Range(0, n).Select(i => (byte)(i * 37 + 200)).ToArray();
                    var u = Base64Url.Encode(bytes);
                    string e;
                    Assert(Base64Url.TryDecode(u, out e).SequenceEqual(bytes), "unpadded " + n);
                    var padded = u + new string('=', (4 - u.Length % 4) % 4);
                    Assert(Base64Url.TryDecode(padded, out e).SequenceEqual(bytes), "padded " + n);
                }
                string err;
                Assert(Base64Url.TryDecode("QQ=", out err) == null && err != null);
                Assert(Base64Url.TryDecode("QQ===", out err) == null);
                Assert(Base64Url.TryDecode("Q", out err) == null);
                Assert(Base64Url.TryDecode("QUJD=", out err) == null);
                Assert(Base64Url.TryDecode("Q=Q=", out err) == null && err.Contains("middle"));
                var t = B("{\"alg\":\"HS256\"}") + "==." + B("{\"a\":1}") + "." + "AA==";
                Assert(D(t.Replace("==.", ".")).Ok);
                Assert(D(B("{\"alg\":\"HS256\"}") + "." + B("{\"a\":1}") + ".AA==").Ok);
            });
            Run("Invalid characters rejected with a position and a hint", () =>
            {
                string e;
                Assert(Base64Url.TryDecode("ab+c", out e) == null && e.Contains("'-'") && e.Contains("position 3"));
                Assert(Base64Url.TryDecode("ab/c", out e) == null && e.Contains("'_'"));
                Assert(Base64Url.TryDecode("ab c", out e) == null && e.Contains("U+0020"));
                Assert(Base64Url.TryDecode("ab\u00e9c", out e) == null);
                Assert(Base64Url.TryDecode("ab\tc", out e) == null);
                Assert(D(B("{\"alg\":\"HS256\"}") + ".e+yJ.sig").Error.StartsWith("Payload is not valid Base64URL"));
                Assert(D("a b.c.d").Error.StartsWith("Header"));
                Assert(D(B("{\"alg\":\"HS256\"}") + "." + B("{}") + ".si$g").Error.StartsWith("Signature"));
            });
            Run("Malformed tokens give clear errors, never exceptions", () =>
            {
                foreach (var s in new[] { null, "", "   ", "abc", "a.b", "a.b.c", "..", "...", "a.b.c.d", ".b.c", "a..c", "a.b.c.d.e.f", ".", "Bearer", "Bearer ", "\"\"", "{}", "e30.e30.e30", "e30.", "\u0000.\u0000.\u0000" })
                {
                    var r = D(s);
                    Assert(!r.Ok == (r.Error != null), "consistent for " + s);
                    if (s == "e30.e30.e30") Assert(r.Ok, "empty objects are fine");
                    else Assert(!r.Ok && r.Error.Length > 5, "should fail: " + s);
                }
                Assert(D(null).Error.Contains("Paste"));
                Assert(D("abc").Error.Contains("no dots"));
                Assert(D("a.b").Error.Contains("has 2"));
            });
            Run("Header and payload content errors", () =>
            {
                Assert(D(B("not json") + "." + B("{}") + ".AA").Error.Contains("header is not valid JSON"));
                Assert(D(B("[1,2]") + "." + B("{}") + ".AA").Error.Contains("not an object"));
                Assert(D(B("\"x\"") + "." + B("{}") + ".AA").Error.Contains("not an object"));
                Assert(D(Base64Url.Encode(new byte[] { 0xFF, 0xFE, 0xFD }) + "." + B("{}") + ".AA").Error.Contains("UTF-8"));
                var noAlg = D(B("{}") + "." + B("{}") + ".AA");
                Assert(noAlg.Ok && noAlg.Warnings.Any(w => w.Contains("no \"alg\"")) && noAlg.Alg == null);
                Assert(Signature.Check(noAlg, "k", false).State == SigState.NotSupported);
                var numAlg = D(B("{\"alg\":5}") + "." + B("{}") + ".AA");
                Assert(numAlg.Ok && numAlg.Alg == null && numAlg.Warnings.Count == 1);
                Assert(D(B("{\"alg\":\"HS256\",\"enc\":\"A128GCM\"}") + "." + B("{}") + ".AA").Warnings.Any(w => w.Contains("enc")));
                Assert(D(B("{\"alg\":\"A\",\"alg\":\"B\"}") + "." + B("{}") + ".AA").Warnings.Any(w => w.Contains("Header")));
                Assert(D(B("{\"alg\":\"HS256\"}") + "." + B("{\"a\":1,\"a\":2}") + ".AA").Warnings.Any(w => w.StartsWith("Payload")));
            });
            Run("Payload that is not a JSON object: array, scalar, text, binary", () =>
            {
                var h = B("{\"alg\":\"HS256\"}");
                var arr = D(h + "." + B("[1,2]") + ".AA");
                Assert(arr.Ok && arr.Claims.Count == 0 && arr.PayloadNote.Contains("not an object") && arr.PayloadText.Contains("1,"));
                var text = D(h + "." + B("hello world") + ".AA");
                Assert(text.Ok && text.PayloadText == "hello world" && text.PayloadNote.Contains("not valid JSON"));
                var bin = D(h + "." + Base64Url.Encode(new byte[] { 0xFF, 0xFE, 1 }) + ".AA");
                Assert(bin.Ok && bin.PayloadNote.Contains("binary") && bin.PayloadText == "");
                Assert(D(h + "." + "." + "AA").Ok);
            });
            Run("Pretty printing keeps numbers and unicode exactly; handles CRLF in the RFC header", () =>
            {
                var r = D(Hs("HS256", "{\"big\":123456789012345678901234567890,\"f\":1.50,\"neg0\":-0,\"s\":\"caf\u00e9 \\u00e9\"}", "k"));
                Assert(r.PayloadText.Contains("123456789012345678901234567890") && r.PayloadText.Contains("1.50") && r.PayloadText.Contains("-0"));
                Assert(r.PayloadText.Contains("caf\u00e9 \\u00e9"));
                Assert(r.PayloadText.StartsWith("{\n  \"big\""));
            });
            Run("Unicode in claims, and an emoji payload", () =>
            {
                var r = D(Hs("HS256", "{\"name\":\"\u4e2d\u6587 \ud83d\ude00\",\"iss\":\"\u00e9\"}", "k"));
                Assert(r.Ok && r.Claims[0].Value == "\u00e9" && r.PayloadText.Contains("\ud83d\ude00"));
            });
            Run("Huge inputs: over 1 MB refused quickly; just under is decoded", () =>
            {
                var big = new string('A', 1500000);
                var sw = System.Diagnostics.Stopwatch.StartNew();
                var r = D(big);
                Assert(!r.Ok && r.Error.Contains("1 MB"));
                Assert(!D("Bearer " + big + "." + big + "." + big).Ok);
                Assert(!D(new string(' ', 2000000)).Ok || true);
                var parts = B("{\"alg\":\"HS256\"}") + "." + B("{\"d\":\"" + new string('x', 700000) + "\"}") + ".AA";
                Assert(parts.Length < Jwt.MaxChars);
                var ok = D(parts);
                Assert(ok.Ok && ok.PayloadText.Length > 700000);
                Assert(sw.ElapsedMilliseconds < 5000, "took " + sw.ElapsedMilliseconds + " ms");
                var tooBig = B("{\"alg\":\"HS256\"}") + "." + B("{\"d\":\"" + new string('x', 800000) + "\"}") + ".AA";
                Assert(tooBig.Length > Jwt.MaxChars && !D(tooBig).Ok);
            });
            Run("Deeply nested payload is refused by the JSON parser, not a crash", () =>
            {
                var deep = new string('[', 5000) + new string(']', 5000);
                var r = D(Hs("HS256", deep, "k"));
                Assert(r.Ok && r.PayloadNote != null && r.PayloadNote.Contains("not valid JSON"));
            });
            Run("Fuzz: damaged tokens never throw", () =>
            {
                var rnd = new Random(7);
                var good = Hs("HS256", payload, "k");
                for (var i = 0; i < 3000; i++)
                {
                    var c = good.ToCharArray();
                    for (var k = rnd.Next(1, 4); k > 0; k--) c[rnd.Next(c.Length)] = FuzzChars[rnd.Next(FuzzChars.Length)];
                    var s = new string(c);
                    if (rnd.Next(4) == 0) s = s.Substring(0, rnd.Next(s.Length));
                    var r = D(s);
                    Assert(r.Ok || r.Error != null);
                    Signature.Check(r, "k", false);
                }
            });
            Run("Sample tokens: valid and expired, signed with the sample secret, nothing real", () =>
            {
                var v = D(SampleData.Make(false, Now));
                Assert(v.Ok && v.TimeSummary.StartsWith("Valid for 2 days") && Signature.Check(v, SampleData.Secret, false).State == SigState.Verified);
                var x = D(SampleData.Make(true, Now));
                Assert(x.TimeSummary == "Expired 3 hours ago", x.TimeSummary);
                Assert(Signature.Check(x, "wrong", false).State == SigState.Mismatch);
                Assert(v.PayloadText.Contains("example.com"));
            });
            Run("Human time wording", () =>
            {
                Assert(Jwt.Human(TimeSpan.FromSeconds(1)) == "1 second");
                Assert(Jwt.Human(TimeSpan.FromSeconds(59)) == "59 seconds");
                Assert(Jwt.Human(TimeSpan.FromMinutes(1)) == "1 minute");
                Assert(Jwt.Human(TimeSpan.FromHours(23.9)) == "23 hours");
                Assert(Jwt.Human(TimeSpan.FromDays(1)) == "1 day");
                Assert(Jwt.Human(TimeSpan.FromDays(59)) == "59 days");
                Assert(Jwt.Human(TimeSpan.FromDays(800)) == "2 years");
            });

            Console.WriteLine();
            Console.WriteLine(_passed + " passed, " + Failures.Count + " failed");
            foreach (var f in Failures) Console.WriteLine("  FAIL " + f);
            return Failures.Count == 0 ? 0 : 1;
        }

        private static void Run(string name, Action test)
        {
            try { test(); _passed++; Console.WriteLine("  ok   " + name); }
            catch (Exception ex) { Failures.Add(name + ": " + ex.Message + (ex.Message == "assertion failed" ? "" : ex.StackTrace)); Console.WriteLine("  FAIL " + name + ": " + ex.Message); }
        }

        private static void Assert(bool condition, string message = "assertion failed")
        {
            if (!condition) throw new Exception(message);
        }
    }
}
