using System;
using System.Text;

namespace JwtDecoder.Core
{
    /// <summary>Strict Base64URL (RFC 4648 section 5). Padding may be missing; if "=" is present it must be correct.</summary>
    public static class Base64Url
    {
        private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

        /// <summary>Returns null and sets <paramref name="error"/> when the text is not valid Base64URL.</summary>
        public static byte[] TryDecode(string s, out string error)
        {
            error = null;
            var n = s.Length;
            var pad = 0;
            while (n > 0 && s[n - 1] == '=') { n--; pad++; }
            if (pad > 2) { error = "too much '=' padding"; return null; }
            for (var i = 0; i < n; i++)
            {
                var c = s[i];
                if (Alphabet.IndexOf(c) >= 0) continue;
                if (c == '+' || c == '/') error = "'" + c + "' is standard Base64; a JWT uses '" + (c == '+' ? '-' : '_') + "' instead (position " + (i + 1) + ")";
                else if (c == '=') error = "'=' padding in the middle (position " + (i + 1) + ")";
                else error = "invalid character " + Describe(c) + " at position " + (i + 1);
                return null;
            }
            var rem = n % 4;
            if (rem == 1) { error = "the length is not valid for Base64URL"; return null; }
            if (pad > 0 && (n + pad) % 4 != 0) { error = "the '=' padding is wrong"; return null; }
            var outLen = n / 4 * 3 + (rem == 2 ? 1 : rem == 3 ? 2 : 0);
            var result = new byte[outLen];
            int acc = 0, bits = 0, o = 0;
            for (var i = 0; i < n; i++)
            {
                acc = (acc << 6) | Alphabet.IndexOf(s[i]);
                bits += 6;
                if (bits >= 8) { bits -= 8; result[o++] = (byte)((acc >> bits) & 0xFF); }
            }
            return result;
        }

        public static string Encode(byte[] data) =>
            Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

        public static string Encode(string text) => Encode(new UTF8Encoding(false).GetBytes(text));

        /// <summary>Decodes a secret given as standard or URL-safe Base64, with or without padding.</summary>
        public static byte[] TryDecodeLenient(string s)
        {
            s = (s ?? "").Trim().Replace("\r", "").Replace("\n", "").Replace(" ", "");
            if (s.Length == 0) return null;
            s = s.Replace('+', '-').Replace('/', '_');
            string err;
            return TryDecode(s, out err);
        }

        private static string Describe(char c) =>
            char.IsControl(c) || char.IsWhiteSpace(c) ? "U+" + ((int)c).ToString("X4") : "'" + c + "'";
    }
}
