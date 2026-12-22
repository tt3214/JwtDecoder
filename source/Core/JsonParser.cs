using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace JwtDecoder.Core
{
    public enum JsonKind : byte { Object, Array, String, Number, True, False, Null }

    /// <summary>
    /// One value. Nothing is copied: <see cref="Start"/> and <see cref="Length"/> point into the source text,
    /// so numbers and strings keep their exact original spelling. For objects, <see cref="Children"/> holds
    /// key, value, key, value... in the original order (duplicates included).
    /// </summary>
    public sealed class JsonNode
    {
        public JsonKind Kind;
        public int Start;
        public int Length;
        public List<JsonNode> Children;
    }

    public sealed class JsonError
    {
        public string Message;
        public int Offset;
        public int Line;
        public int Column;
        /// <summary>A short piece of the offending line (one line, control characters shown as spaces).</summary>
        public string Excerpt;
        /// <summary>Spaces and a caret that line up under <see cref="Excerpt"/>.</summary>
        public string Pointer;

        public string Summary => "Line " + Line + ", column " + Column + ": " + Message;
        public string Describe() => Summary + "\n" + Excerpt + "\n" + Pointer;
    }

    public sealed class JsonStats
    {
        public int Objects;
        public int Arrays;
        /// <summary>Deepest nesting of objects and arrays. A lone scalar is 0, "[]" is 1.</summary>
        public int MaxDepth;
    }

    public sealed class ParseResult
    {
        public string Text;
        public JsonNode Root;
        public JsonError Error;
        public List<string> Warnings = new List<string>();
        public int DuplicateKeys;
        public JsonStats Stats = new JsonStats();
        public bool Ok => Error == null;
    }

    /// <summary>Strict RFC 8259 parser (optionally tolerating comments and trailing commas). Iterative: nesting never uses the call stack.</summary>
    public static class JsonParser
    {
        public const int DefaultMaxDepth = 1000;

        public static ParseResult Parse(string text, bool lenient = false, int maxDepth = DefaultMaxDepth)
        {
            if (text == null) text = "";
            var result = new ParseResult { Text = text };
            var parser = new Parser(text, lenient, maxDepth, result);
            try { parser.Run(); }
            catch (ParseException ex) { result.Error = MakeError(text, ex.Offset, ex.Message); result.Root = null; }
            return result;
        }

        /// <summary>Returns the decoded text of a string node (escapes resolved).</summary>
        public static string DecodeString(string text, JsonNode node)
        {
            var start = node.Start + 1;
            var end = node.Start + node.Length - 1;
            if (text.IndexOf('\\', start, end - start) < 0) return text.Substring(start, end - start);
            var sb = new StringBuilder(end - start);
            for (var i = start; i < end; i++)
            {
                var c = text[i];
                if (c != '\\') { sb.Append(c); continue; }
                var e = text[++i];
                switch (e)
                {
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'u':
                        sb.Append((char)int.Parse(text.Substring(i + 1, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture));
                        i += 4;
                        break;
                    default: sb.Append(e); break; // " \ /
                }
            }
            return sb.ToString();
        }

        public static void Locate(string text, int offset, out int line, out int column, out int lineStart, out int lineEnd)
        {
            if (offset > text.Length) offset = text.Length;
            line = 1;
            lineStart = 0;
            for (var i = 0; i < offset; i++)
            {
                var c = text[i];
                if (c == '\n' || (c == '\r' && (i + 1 >= text.Length || text[i + 1] != '\n')))
                {
                    line++;
                    lineStart = i + 1;
                }
            }
            column = offset - lineStart + 1;
            lineEnd = offset;
            while (lineEnd < text.Length && text[lineEnd] != '\n' && text[lineEnd] != '\r') lineEnd++;
        }

        private static JsonError MakeError(string text, int offset, string message)
        {
            Locate(text, offset, out var line, out var col, out var ls, out var le);
            const int radius = 30;
            var s = Math.Max(ls, offset - radius);
            var e = Math.Min(le, offset + radius);
            var sb = new StringBuilder();
            if (s > ls) sb.Append('\u2026');
            for (var i = s; i < e; i++) sb.Append(text[i] < ' ' ? ' ' : text[i]);
            if (e < le) sb.Append('\u2026');
            var pointer = new string(' ', (s > ls ? 1 : 0) + (offset - s)) + "^";
            return new JsonError { Message = message, Offset = offset, Line = line, Column = col, Excerpt = sb.ToString(), Pointer = pointer };
        }

        private sealed class ParseException : Exception
        {
            public readonly int Offset;
            public ParseException(int offset, string message) : base(message) { Offset = offset; }
        }

        private sealed class Parser
        {
            private const int StValue = 0, StKey = 1, StColon = 2, StAfter = 3;
            private readonly string _t;
            private readonly bool _lenient;
            private readonly int _maxDepth;
            private readonly ParseResult _r;
            private readonly List<JsonNode> _stack = new List<JsonNode>();
            private readonly List<string> _dupMessages = new List<string>();
            private int _p;
            private int _loneSurrogates;
            private int _hugeNumbers;

            public Parser(string text, bool lenient, int maxDepth, ParseResult result)
            {
                _t = text; _lenient = lenient; _maxDepth = maxDepth; _r = result;
            }

            private void Fail(int offset, string message) => throw new ParseException(offset, message);

            public void Run()
            {
                var t = _t;
                if (t.Length > 0 && t[0] == '\uFEFF') _p = 1;
                var state = StValue;
                var afterComma = false;
                JsonNode root = null;
                for (;;)
                {
                    SkipTrivia();
                    if (_p >= t.Length)
                    {
                        if (_stack.Count > 0)
                            Fail(_p, "The input ends before the " + (Top.Kind == JsonKind.Array ? "array (missing ']')" : "object (missing '}')") + " is closed.");
                        if (state == StAfter) break;
                        Fail(_p, "Nothing to read: the input is empty.");
                    }
                    var c = t[_p];
                    if (c == '/' && _p + 1 < t.Length && (t[_p + 1] == '/' || t[_p + 1] == '*'))
                        Fail(_p, "Comments are not allowed in strict JSON. Tick \"Allow comments and trailing commas\" to accept them.");
                    switch (state)
                    {
                        case StValue:
                            if (c == ']' && _stack.Count > 0 && Top.Kind == JsonKind.Array)
                            {
                                if (Top.Children.Count == 0 || (afterComma && _lenient)) { Close(); state = StAfter; afterComma = false; break; }
                                Fail(_p, "A value is expected after the comma. Trailing commas are not allowed in strict JSON.");
                            }
                            if (c == '{') { Push(JsonKind.Object, ref root); state = StKey; afterComma = false; }
                            else if (c == '[') { Push(JsonKind.Array, ref root); state = StValue; afterComma = false; }
                            else { Attach(Scalar(), ref root); state = StAfter; afterComma = false; }
                            break;
                        case StKey:
                            if (c == '}')
                            {
                                if (Top.Children.Count == 0 || (afterComma && _lenient)) { Close(); state = StAfter; afterComma = false; break; }
                                Fail(_p, "A property name is expected after the comma. Trailing commas are not allowed in strict JSON.");
                            }
                            if (c != '"')
                                Fail(_p, "Expected a property name in double quotes but found " + Found(c) + "." + (c == '\'' ? " Single quotes are not allowed in JSON." : ""));
                            Top.Children.Add(ScanString());
                            state = StColon;
                            break;
                        case StColon:
                            if (c != ':') Fail(_p, "Expected ':' after the property name but found " + Found(c) + ".");
                            _p++;
                            state = StValue;
                            afterComma = false;
                            break;
                        default: // StAfter
                            if (_stack.Count == 0) Fail(_p, "Unexpected extra text after the JSON value (found " + Found(c) + ").");
                            if (Top.Kind == JsonKind.Array)
                            {
                                if (c == ',') { _p++; state = StValue; afterComma = true; }
                                else if (c == ']') { Close(); }
                                else Fail(_p, "Expected ',' or ']' but found " + Found(c) + ".");
                            }
                            else
                            {
                                if (c == ',') { _p++; state = StKey; afterComma = true; }
                                else if (c == '}') { Close(); }
                                else Fail(_p, "Expected ',' or '}' but found " + Found(c) + ".");
                            }
                            break;
                    }
                }
                _r.Root = root;
                FinishWarnings();
            }

            private JsonNode Top => _stack[_stack.Count - 1];

            private static string Found(char c) =>
                c < ' ' || c == '\u007f' ? "a control character (U+" + ((int)c).ToString("X4") + ")" : "'" + c + "'";

            private void Attach(JsonNode node, ref JsonNode root)
            {
                if (_stack.Count == 0) root = node;
                else Top.Children.Add(node);
            }

            private void Push(JsonKind kind, ref JsonNode root)
            {
                if (_stack.Count + 1 > _maxDepth)
                    Fail(_p, "Nested too deeply: more than " + _maxDepth + " levels of objects and arrays. This limit keeps the program safe from broken or hostile files.");
                var node = new JsonNode { Kind = kind, Start = _p, Children = new List<JsonNode>() };
                Attach(node, ref root);
                _stack.Add(node);
                if (kind == JsonKind.Object) _r.Stats.Objects++; else _r.Stats.Arrays++;
                if (_stack.Count > _r.Stats.MaxDepth) _r.Stats.MaxDepth = _stack.Count;
                _p++;
            }

            private void Close()
            {
                var node = Top;
                _stack.RemoveAt(_stack.Count - 1);
                _p++;
                node.Length = _p - node.Start;
                if (node.Kind == JsonKind.Object && node.Children.Count >= 4) CheckDuplicates(node);
            }

            private void CheckDuplicates(JsonNode obj)
            {
                var seen = new Dictionary<string, int>(StringComparer.Ordinal);
                for (var i = 0; i < obj.Children.Count; i += 2)
                {
                    var keyNode = obj.Children[i];
                    var key = DecodeString(_t, keyNode);
                    if (!seen.TryGetValue(key, out var first)) { seen[key] = keyNode.Start; continue; }
                    _r.DuplicateKeys++;
                    if (_dupMessages.Count < 20)
                    {
                        Locate(_t, keyNode.Start, out var l2, out var c2, out _, out _);
                        Locate(_t, first, out var l1, out var c1, out _, out _);
                        var shown = key.Length > 40 ? key.Substring(0, 40) + "\u2026" : key;
                        _dupMessages.Add("Duplicate key \"" + Printable(shown) + "\" at line " + l2 + ", column " + c2 +
                                         " (first used at line " + l1 + ", column " + c1 + "). Both are kept.");
                    }
                }
            }

            private static string Printable(string s)
            {
                var sb = new StringBuilder(s.Length);
                foreach (var ch in s) sb.Append(ch < ' ' ? ' ' : ch);
                return sb.ToString();
            }

            private void FinishWarnings()
            {
                _r.Warnings.AddRange(_dupMessages);
                if (_r.DuplicateKeys > _dupMessages.Count)
                    _r.Warnings.Add("\u2026and " + (_r.DuplicateKeys - _dupMessages.Count) + " more duplicate keys. All of them are kept.");
                if (_hugeNumbers > 0)
                    _r.Warnings.Add(_hugeNumbers + (_hugeNumbers == 1 ? " number is" : " numbers are") +
                                    " too large for a 64-bit float (about 1.8e308). It is kept exactly as written, but other programs may read it as infinity.");
                if (_loneSurrogates > 0)
                    _r.Warnings.Add(_loneSurrogates + (_loneSurrogates == 1 ? " \\u escape is" : " \\u escapes are") +
                                    " an unpaired surrogate (half of an emoji or similar). It is kept as written, but it is not valid text and other programs may reject it.");
            }

            private void SkipTrivia()
            {
                var t = _t;
                while (_p < t.Length)
                {
                    var c = t[_p];
                    if (c == ' ' || c == '\t' || c == '\n' || c == '\r') { _p++; continue; }
                    if (_lenient && c == '/' && _p + 1 < t.Length)
                    {
                        if (t[_p + 1] == '/')
                        {
                            _p += 2;
                            while (_p < t.Length && t[_p] != '\n' && t[_p] != '\r') _p++;
                            continue;
                        }
                        if (t[_p + 1] == '*')
                        {
                            var end = t.IndexOf("*/", _p + 2, StringComparison.Ordinal);
                            if (end < 0) Fail(_p, "This comment is never closed (missing */).");
                            _p = end + 2;
                            continue;
                        }
                    }
                    break;
                }
            }

            private JsonNode Scalar()
            {
                var c = _t[_p];
                if (c == '"') return ScanString();
                if (c == '-' || (c >= '0' && c <= '9')) return Number();
                if (c == '+') Fail(_p, "Numbers cannot start with '+'.");
                if (c == '.') Fail(_p, "Numbers need a digit before the decimal point (write 0.5, not .5).");
                if (c == '\'') Fail(_p, "Strings must use double quotes, not single quotes.");
                if (char.IsLetter(c) || c == '_')
                {
                    var start = _p;
                    var e = _p;
                    while (e < _t.Length && (char.IsLetterOrDigit(_t[e]) || _t[e] == '_' || _t[e] == '$')) e++;
                    var word = _t.Substring(start, e - start);
                    if (word == "true" || word == "false" || word == "null")
                    {
                        _p = e;
                        return new JsonNode { Kind = word == "true" ? JsonKind.True : word == "false" ? JsonKind.False : JsonKind.Null, Start = start, Length = e - start };
                    }
                    var shown = word.Length > 20 ? word.Substring(0, 20) + "\u2026" : word;
                    var lower = word.ToLowerInvariant();
                    if (lower == "true" || lower == "false" || lower == "null")
                        Fail(start, "'" + shown + "' must be written in lower case: " + lower + ".");
                    if (lower == "nan" || lower == "infinity" || lower == "undefined")
                        Fail(start, "'" + shown + "' is not valid in JSON. Only true, false, null, numbers, strings, objects and arrays are.");
                    Fail(start, "Unexpected text '" + shown + "'. A value must be a string in double quotes, a number, true, false, null, an object or an array.");
                }
                Fail(_p, "Unexpected " + Found(c) + ". A value was expected here.");
                return null;
            }

            private JsonNode Number()
            {
                var t = _t;
                var start = _p;
                var p = _p;
                if (t[p] == '-') p++;
                if (p >= t.Length || t[p] < '0' || t[p] > '9') Fail(p, "A digit is needed after the minus sign.");
                if (t[p] == '0')
                {
                    p++;
                    if (p < t.Length && t[p] >= '0' && t[p] <= '9') Fail(p, "Numbers cannot have leading zeros (write 7, not 07).");
                }
                else while (p < t.Length && t[p] >= '0' && t[p] <= '9') p++;
                var hasExp = false;
                if (p < t.Length && t[p] == '.')
                {
                    p++;
                    if (p >= t.Length || t[p] < '0' || t[p] > '9') Fail(p, "A digit is needed after the decimal point (write 1.0, not 1.).");
                    while (p < t.Length && t[p] >= '0' && t[p] <= '9') p++;
                }
                if (p < t.Length && (t[p] == 'e' || t[p] == 'E'))
                {
                    hasExp = true;
                    p++;
                    if (p < t.Length && (t[p] == '+' || t[p] == '-')) p++;
                    if (p >= t.Length || t[p] < '0' || t[p] > '9') Fail(p, "A digit is needed in the exponent.");
                    while (p < t.Length && t[p] >= '0' && t[p] <= '9') p++;
                }
                var len = p - start;
                if (hasExp || len > 308)
                {
                    if (!double.TryParse(t.Substring(start, len), NumberStyles.Float, CultureInfo.InvariantCulture, out var d) || double.IsInfinity(d))
                        _hugeNumbers++;
                }
                _p = p;
                return new JsonNode { Kind = JsonKind.Number, Start = start, Length = len };
            }

            private static bool IsHex(char c) => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');

            private bool HexAt(int i) =>
                i + 4 <= _t.Length && IsHex(_t[i]) && IsHex(_t[i + 1]) && IsHex(_t[i + 2]) && IsHex(_t[i + 3]);

            private int HexValue(int i) => int.Parse(_t.Substring(i, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture);

            private JsonNode ScanString()
            {
                var t = _t;
                var start = _p;
                var p = _p + 1;
                for (;;)
                {
                    if (p >= t.Length) Fail(start, "This string is never closed (the closing double quote is missing).");
                    var c = t[p];
                    if (c == '"') { p++; break; }
                    if (c < ' ')
                        Fail(p, "A string cannot contain " + (c == '\n' || c == '\r' ? "a line break" : "a control character") + ". Write it as \\n, \\t or \\uXXXX. (If the closing quote is missing, the string runs on to the next line.)");
                    if (c != '\\') { p++; continue; }
                    if (p + 1 >= t.Length) Fail(start, "This string is never closed (the closing double quote is missing).");
                    var e = t[p + 1];
                    if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') { p += 2; continue; }
                    if (e != 'u') Fail(p, "Invalid escape \\" + (e < ' ' ? "(control character)" : e.ToString()) + ". Valid escapes are \\\" \\\\ \\/ \\b \\f \\n \\r \\t and \\uXXXX.");
                    if (!HexAt(p + 2)) Fail(p, "Invalid \\u escape: it needs exactly four hex digits (0-9, a-f).");
                    var code = HexValue(p + 2);
                    p += 6;
                    if (code >= 0xD800 && code <= 0xDBFF)
                    {
                        if (p + 1 < t.Length && t[p] == '\\' && t[p + 1] == 'u' && HexAt(p + 2))
                        {
                            var low = HexValue(p + 2);
                            if (low >= 0xDC00 && low <= 0xDFFF) { p += 6; continue; }
                        }
                        _loneSurrogates++;
                    }
                    else if (code >= 0xDC00 && code <= 0xDFFF) _loneSurrogates++;
                }
                _p = p;
                return new JsonNode { Kind = JsonKind.String, Start = start, Length = p - start };
            }
        }
    }
}
