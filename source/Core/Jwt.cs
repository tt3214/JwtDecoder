using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text;

namespace JwtDecoder.Core
{
    public sealed class Claim
    {
        public string Name;
        public string Value;
        public string Local;
        public string Utc;
        public string Status;
        /// <summary>0 neutral, 1 good, 2 warning, 3 bad.</summary>
        public int Severity;
    }

    public sealed class JwtResult
    {
        public bool Ok;
        public string Error;
        public bool IsJwe;
        public int PartCount;
        public string HeaderText = "";
        public string PayloadText = "";
        public string PayloadNote;
        public string Alg;
        public bool AlgNone;
        public int SignatureBytes;
        public byte[] Signature;
        public string SigningInput;
        public List<Claim> Claims = new List<Claim>();
        public List<string> Warnings = new List<string>();
        /// <summary>The time status from exp / nbf, e.g. "Expired 3 hours ago". Null when the token has neither.</summary>
        public string TimeSummary;
        public int TimeSeverity;
    }

    public static class Jwt
    {
        public const int MaxChars = 1000000;
        public const string ClockSkewNote =
            "Times are compared with this PC's clock. Servers usually allow a few minutes of clock skew, so a token that is only seconds or minutes past a limit may be judged differently elsewhere.";

        /// <summary>Removes whitespace, surrounding quotes and a leading "Bearer ".</summary>
        public static string Clean(string input)
        {
            var s = (input ?? "").Trim();
            s = StripQuotes(s);
            if (s.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase)) s = s.Substring(14).Trim();
            if (s.StartsWith("Bearer", StringComparison.OrdinalIgnoreCase) && s.Length > 6 && char.IsWhiteSpace(s[6])) s = s.Substring(7).Trim();
            s = StripQuotes(s);
            return s.Replace("\r", "").Replace("\n", "");
        }

        private static string StripQuotes(string s)
        {
            if (s.Length >= 2 && ((s[0] == '"' && s[s.Length - 1] == '"') || (s[0] == '\'' && s[s.Length - 1] == '\'') ||
                                  (s[0] == '`' && s[s.Length - 1] == '`')))
                return s.Substring(1, s.Length - 2).Trim();
            return s;
        }

        public static JwtResult Decode(string input, DateTime nowUtc)
        {
            var r = new JwtResult();
            if (input != null && input.Length > MaxChars + 64)
            {
                r.Error = "The text is larger than the 1 MB limit, so it is not a normal token.";
                return r;
            }
            var token = Clean(input);
            if (token.Length == 0) { r.Error = "Paste a token to decode it."; return r; }
            if (token.Length > MaxChars) { r.Error = "The token is larger than the 1 MB limit."; return r; }
            var parts = token.Split('.');
            r.PartCount = parts.Length;
            if (parts.Length == 5) return DecodeJwe(r, parts);
            if (parts.Length != 3)
            {
                r.Error = parts.Length == 1
                    ? "This does not look like a JWT: there are no dots. A JWT has three parts separated by dots."
                    : "A JWT has three parts separated by dots (or five for an encrypted one); this has " + parts.Length + ".";
                return r;
            }

            string err;
            var headerBytes = Part(parts[0], "Header", out err);
            if (headerBytes == null) { r.Error = err; return r; }
            string headerJson = Utf8(headerBytes, "Header", out err);
            if (headerJson == null) { r.Error = err; return r; }
            var h = JsonParser.Parse(headerJson);
            if (!h.Ok) { r.Error = "The header is not valid JSON. " + h.Error.Summary; return r; }
            if (h.Root.Kind != JsonKind.Object) { r.Error = "The header is JSON but not an object, so this is not a JWT."; return r; }
            r.HeaderText = Pretty(h);
            r.Warnings.AddRange(h.Warnings.Select(w => "Header: " + w));
            var alg = Get(h, "alg");
            if (alg == null) r.Warnings.Add("The header has no \"alg\" (algorithm).");
            else if (alg.Kind != JsonKind.String) { r.Warnings.Add("The header's \"alg\" is not text."); }
            else r.Alg = JsonParser.DecodeString(headerJson, alg);
            r.AlgNone = r.Alg != null && r.Alg.Equals("none", StringComparison.OrdinalIgnoreCase);
            if (Get(h, "enc") != null) r.Warnings.Add("The header has \"enc\", which belongs to encrypted tokens (JWE), but there are only three parts.");

            var payloadBytes = Part(parts[1], "Payload", out err);
            if (payloadBytes == null) { r.Error = err; return r; }
            var sig = Part(parts[2], "Signature", out err);
            if (sig == null) { r.Error = err; return r; }
            r.Signature = sig;
            r.SignatureBytes = sig.Length;
            r.SigningInput = parts[0] + "." + parts[1];

            string payloadJson;
            try { payloadJson = new UTF8Encoding(false, true).GetString(payloadBytes); }
            catch (ArgumentException)
            {
                r.PayloadNote = "The payload is " + payloadBytes.Length + " bytes of binary data, not text, so it cannot be shown.";
                r.Ok = true;
                return r;
            }
            var p = JsonParser.Parse(payloadJson);
            if (!p.Ok)
            {
                r.PayloadText = payloadJson;
                r.PayloadNote = "The payload is not valid JSON (" + p.Error.Summary + "), so it is shown as plain text and there are no claims.";
                r.Ok = true;
                return r;
            }
            r.PayloadText = Pretty(p);
            r.Warnings.AddRange(p.Warnings.Select(w => "Payload: " + w));
            if (p.Root.Kind != JsonKind.Object)
                r.PayloadNote = "The payload is valid JSON but not an object, so there are no claims.";
            else
                BuildClaims(r, p, payloadJson, nowUtc);
            r.Ok = true;
            return r;
        }

        private static JwtResult DecodeJwe(JwtResult r, string[] parts)
        {
            r.IsJwe = true;
            string err;
            var hb = Part(parts[0], "Header", out err);
            var hj = hb == null ? null : Utf8(hb, "Header", out err);
            if (hj == null) { r.Error = err; return r; }
            var h = JsonParser.Parse(hj);
            if (!h.Ok || h.Root.Kind != JsonKind.Object) { r.Error = "The first part is not a JSON header, so this is not a JWE."; return r; }
            r.HeaderText = Pretty(h);
            var alg = Get(h, "alg");
            if (alg != null && alg.Kind == JsonKind.String) r.Alg = JsonParser.DecodeString(hj, alg);
            r.Ok = true;
            return r;
        }

        private static byte[] Part(string part, string name, out string error)
        {
            string e;
            var b = Base64Url.TryDecode(part, out e);
            error = b == null ? name + " is not valid Base64URL: " + e + "." : null;
            return b;
        }

        private static string Utf8(byte[] bytes, string name, out string error)
        {
            error = null;
            try { return new UTF8Encoding(false, true).GetString(bytes); }
            catch (ArgumentException) { error = name + " is not valid UTF-8 text."; return null; }
        }

        private static string Pretty(ParseResult doc) => JsonWriter.Write(doc, new WriteOptions { Indent = "  " });

        private static JsonNode Get(ParseResult doc, string key)
        {
            JsonNode found = null;
            var c = doc.Root.Children;
            for (var i = 0; i + 1 < c.Count; i += 2)
                if (JsonParser.DecodeString(doc.Text, c[i]) == key) found = c[i + 1];
            return found;
        }

        // ---- claims and times ----

        private static readonly string[] ClaimNames = { "iss", "sub", "aud", "exp", "nbf", "iat", "jti" };

        private static void BuildClaims(JwtResult r, ParseResult doc, string text, DateTime now)
        {
            foreach (var name in ClaimNames)
            {
                var node = Get(doc, name);
                var claim = new Claim { Name = name, Value = node == null ? "\u2014" : Show(text, node), Local = "", Utc = "" };
                if (node == null)
                {
                    if (name == "exp") { claim.Status = "No expiry set"; claim.Severity = 2; }
                    r.Claims.Add(claim);
                    continue;
                }
                if (name == "exp" || name == "nbf" || name == "iat") TimeClaim(r, claim, node, text, now);
                else if (name == "aud" && node.Kind != JsonKind.String && node.Kind != JsonKind.Array)
                    claim.Status = "Should be text or a list";
                r.Claims.Add(claim);
            }
        }

        private static string Show(string text, JsonNode n)
        {
            string s;
            if (n.Kind == JsonKind.String) s = JsonParser.DecodeString(text, n);
            else if (n.Kind == JsonKind.Array && n.Children.All(c => c.Kind == JsonKind.String))
                s = string.Join(", ", n.Children.Select(c => JsonParser.DecodeString(text, c)));
            else s = text.Substring(n.Start, n.Length);
            s = s.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");
            return s.Length > 300 ? s.Substring(0, 300) + "\u2026" : s;
        }

        public const double MaxUnixSeconds = 253402300799; // 9999-12-31T23:59:59Z

        private static void TimeClaim(JwtResult r, Claim c, JsonNode node, string text, DateTime now)
        {
            double secs;
            if (node.Kind != JsonKind.Number ||
                !double.TryParse(text.Substring(node.Start, node.Length), NumberStyles.Float, CultureInfo.InvariantCulture, out secs))
            {
                c.Status = "Not a number (should be seconds since 1970)"; c.Severity = 3;
                return;
            }
            if (secs < 0 || secs > MaxUnixSeconds || double.IsNaN(secs))
            {
                c.Status = "Out of range" + (secs > 1e11 && secs < 1e14 ? " (looks like milliseconds)" : ""); c.Severity = 3;
                return;
            }
            var when = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(Math.Floor(secs));
            c.Utc = when.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC";
            c.Local = when.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            var delta = when - now; // positive: in the future
            var ago = Human(delta.Duration());
            var near = delta.Duration() < TimeSpan.FromSeconds(60);
            switch (c.Name)
            {
                case "exp":
                    if (now >= when)
                    {
                        c.Status = near ? "Expired just now" : "Expired " + ago + " ago"; c.Severity = 3;
                    }
                    else { c.Status = "Valid for " + ago + " more"; c.Severity = 1; }
                    break;
                case "nbf":
                    if (now < when) { c.Status = near ? "Not valid yet (starts in seconds)" : "Not valid yet (starts in " + ago + ")"; c.Severity = 3; }
                    else { c.Status = "Active since " + ago + " ago"; c.Severity = 1; }
                    break;
                default: // iat
                    if (when > now) { c.Status = "Issued in the future (clock skew?)"; c.Severity = 2; }
                    else { c.Status = "Issued " + ago + " ago"; c.Severity = 0; }
                    break;
            }
            if (c.Name == "exp" || c.Name == "nbf")
            {
                if (c.Name == "nbf" && c.Severity == 3) { r.TimeSummary = c.Status; r.TimeSeverity = 3; }
                else if (c.Name == "exp" && (r.TimeSummary == null || c.Severity == 3)) { r.TimeSummary = c.Status; r.TimeSeverity = c.Severity; }
            }
        }

        public static string Human(TimeSpan t)
        {
            var s = (long)Math.Floor(t.TotalSeconds);
            if (s < 60) return s + (s == 1 ? " second" : " seconds");
            var m = s / 60;
            if (m < 60) return m + (m == 1 ? " minute" : " minutes");
            var h = m / 60;
            if (h < 24) return h + (h == 1 ? " hour" : " hours");
            var d = h / 24;
            if (d < 60) return d + (d == 1 ? " day" : " days");
            if (d < 730) { var mo = d / 30; return mo + " months"; }
            var y = d / 365;
            return y + " years";
        }

        public static string FormatSize(long bytes) =>
            bytes == 1 ? "1 byte" : bytes + " bytes";
    }
}
