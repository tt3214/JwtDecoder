using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace JwtDecoder.Core
{
    public enum SigState { NotChecked, Verified, Mismatch, NotSupported, KeyError, Unsigned }

    public sealed class SigResult
    {
        public SigState State;
        public string Message;
    }

    /// <summary>Offline signature checks: HS256/384/512, RS256/384/512 and PS256/384/512. Everything else is reported as not supported.</summary>
    public static class Signature
    {
        public static SigResult Check(JwtResult token, string key, bool keyIsBase64)
        {
            if (token == null || !token.Ok || token.IsJwe || token.Signature == null)
                return new SigResult { State = SigState.NotChecked, Message = "Nothing to check." };
            if (token.AlgNone)
                return new SigResult
                {
                    State = SigState.Unsigned,
                    Message = token.SignatureBytes == 0
                        ? "alg \"none\": this token is NOT signed. Anyone can create or change it. A service that accepts it is not checking who made it."
                        : "alg \"none\" but a signature is present. A token with alg \"none\" is NOT protected, whatever the signature says."
                };
            var alg = token.Alg;
            if (alg == null)
                return new SigResult { State = SigState.NotSupported, Message = "Not supported: the header has no usable \"alg\"." };
            bool hs = alg == "HS256" || alg == "HS384" || alg == "HS512";
            bool rs = alg == "RS256" || alg == "RS384" || alg == "RS512";
            bool ps = alg == "PS256" || alg == "PS384" || alg == "PS512";
            if (!hs && !rs && !ps)
                return new SigResult { State = SigState.NotSupported, Message = "Not supported in this version: " + alg + ". Only HS256/384/512, RS256/384/512 and PS256/384/512 can be checked, so this signature was not checked." };
            if (string.IsNullOrWhiteSpace(key))
                return new SigResult { State = SigState.NotChecked, Message = "Not checked yet. " + (hs ? "Enter the secret" : "Paste the PEM public key") + " to check the signature." };

            var data = Encoding.ASCII.GetBytes(token.SigningInput);
            var bits = alg.Substring(2);
            if (hs)
            {
                byte[] secret = keyIsBase64 ? Base64Url.TryDecodeLenient(key) : new UTF8Encoding(false).GetBytes(key);
                if (secret == null || secret.Length == 0)
                    return new SigResult { State = SigState.KeyError, Message = "The secret is not valid Base64. Untick \"Secret is Base64\" if it is plain text." };
                byte[] mac;
                using (var h = bits == "256" ? (HMAC)new HMACSHA256(secret) : bits == "384" ? new HMACSHA384(secret) : new HMACSHA512(secret))
                    mac = h.ComputeHash(data);
                return FixedEquals(mac, token.Signature)
                    ? new SigResult { State = SigState.Verified, Message = "Signature verified: it matches this secret (" + alg + ")." }
                    : new SigResult { State = SigState.Mismatch, Message = "The signature does NOT match this secret. The secret is wrong, or the token was changed." };
            }

            RSAParameters p;
            string err;
            if (!Pem.TryParseRsaPublicKey(key, out p, out err))
                return new SigResult { State = SigState.KeyError, Message = err };
            try
            {
                var name = bits == "256" ? HashAlgorithmName.SHA256 : bits == "384" ? HashAlgorithmName.SHA384 : HashAlgorithmName.SHA512;
                byte[] hash;
                using (var sha = bits == "256" ? (HashAlgorithm)SHA256.Create() : bits == "384" ? SHA384.Create() : SHA512.Create())
                    hash = sha.ComputeHash(data);
                using (var rsa = new RSACng())
                {
                    rsa.ImportParameters(p);
                    var ok = rsa.VerifyHash(hash, token.Signature, name, ps ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1);
                    return ok
                        ? new SigResult { State = SigState.Verified, Message = "Signature verified: it matches this public key (" + alg + ")." }
                        : new SigResult { State = SigState.Mismatch, Message = "The signature does NOT match this public key. The key is wrong, or the token was changed." };
                }
            }
            catch (CryptographicException)
            {
                return new SigResult { State = SigState.Mismatch, Message = "The signature does NOT match this public key (or the key cannot be used with " + alg + ")." };
            }
        }

        private static bool FixedEquals(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;
            var diff = 0;
            for (var i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }
    }

    /// <summary>Reads an RSA public key from PEM (SubjectPublicKeyInfo "PUBLIC KEY", or PKCS#1 "RSA PUBLIC KEY"). .NET Framework 4.8 has no built-in importer.</summary>
    public static class Pem
    {
        public static bool TryParseRsaPublicKey(string pem, out RSAParameters p, out string error)
        {
            p = default(RSAParameters);
            error = null;
            pem = (pem ?? "").Trim();
            string label = null, body = pem;
            var b = pem.IndexOf("-----BEGIN ", StringComparison.Ordinal);
            if (b >= 0)
            {
                var e = pem.IndexOf("-----", b + 11, StringComparison.Ordinal);
                if (e < 0) { error = "The PEM text is incomplete."; return false; }
                label = pem.Substring(b + 11, e - b - 11);
                var end = pem.IndexOf("-----END", e, StringComparison.Ordinal);
                if (end < 0) { error = "The PEM text has no -----END line."; return false; }
                body = pem.Substring(e + 5, end - e - 5);
                if (label.Contains("PRIVATE"))
                {
                    error = "This is a private key. Never paste a private key here; paste the PUBLIC key (-----BEGIN PUBLIC KEY-----).";
                    return false;
                }
                if (label != "PUBLIC KEY" && label != "RSA PUBLIC KEY")
                {
                    error = "Only a public key (-----BEGIN PUBLIC KEY-----) is supported, not \"" + label + "\".";
                    return false;
                }
            }
            byte[] der;
            try { der = Convert.FromBase64String(new string(body.Where(c => !char.IsWhiteSpace(c)).ToArray())); }
            catch (FormatException) { error = "The key is not valid Base64 PEM."; return false; }
            try
            {
                var pos = 0;
                int start, len;
                Read(der, ref pos, der.Length, 0x30, out start, out len);
                var inner = start;
                var innerEnd = start + len;
                if (label != "RSA PUBLIC KEY")
                {
                    // SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID, params }, BIT STRING { PKCS#1 } }
                    int aStart, aLen;
                    var q = inner;
                    Read(der, ref q, innerEnd, 0x30, out aStart, out aLen);
                    int oStart, oLen;
                    var o = aStart;
                    Read(der, ref o, aStart + aLen, 0x06, out oStart, out oLen);
                    var oid = der.Skip(oStart).Take(oLen).ToArray();
                    var rsaOid = new byte[] { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
                    var pssOid = new byte[] { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
                    if (!oid.SequenceEqual(rsaOid) && !oid.SequenceEqual(pssOid))
                    {
                        error = "This is not an RSA public key (ES256 and other key types are not supported in this version).";
                        return false;
                    }
                    int bStart, bLen;
                    Read(der, ref q, innerEnd, 0x03, out bStart, out bLen);
                    if (bLen < 1 || der[bStart] != 0) throw new FormatException();
                    pos = bStart + 1;
                    Read(der, ref pos, bStart + bLen, 0x30, out inner, out len);
                    innerEnd = inner + len;
                }
                int mStart, mLen, eStart, eLen;
                var r = inner;
                Read(der, ref r, innerEnd, 0x02, out mStart, out mLen);
                Read(der, ref r, innerEnd, 0x02, out eStart, out eLen);
                var n = Trim(der, mStart, mLen);
                var ex = Trim(der, eStart, eLen);
                if (n.Length * 8 < 1024 || n.Length * 8 > 16384 + 8) { error = "The RSA key size is not supported (1024 to 16384 bits)."; return false; }
                p = new RSAParameters { Modulus = n, Exponent = ex };
                return true;
            }
            catch (Exception ex) when (ex is FormatException || ex is IndexOutOfRangeException || ex is ArgumentException)
            {
                error = "The key could not be read. Paste a PEM public key that starts with -----BEGIN PUBLIC KEY-----.";
                return false;
            }
        }

        private static byte[] Trim(byte[] d, int start, int len)
        {
            while (len > 1 && d[start] == 0) { start++; len--; }
            return d.Skip(start).Take(len).ToArray();
        }

        /// <summary>Reads one DER element with the given tag at <paramref name="pos"/>, and moves pos past it.</summary>
        private static void Read(byte[] d, ref int pos, int limit, byte tag, out int start, out int len)
        {
            if (pos >= limit || d[pos] != tag) throw new FormatException();
            pos++;
            int l = d[pos++];
            if (l >= 0x80)
            {
                var n = l & 0x7F;
                if (n == 0 || n > 3) throw new FormatException();
                l = 0;
                for (var i = 0; i < n; i++) l = (l << 8) | d[pos++];
            }
            if (l < 0 || pos + l > limit) throw new FormatException();
            start = pos;
            len = l;
            pos += l;
        }
    }
}
