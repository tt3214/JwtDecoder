using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace JwtDecoder.Core
{
    public sealed class WriteOptions
    {
        /// <summary>The text for one level of indentation ("  ", "    " or "\t"), or null for minified output.</summary>
        public string Indent = "  ";
        public bool SortKeys;
        public bool EscapeNonAscii;
    }

    /// <summary>Writes a parsed document back out. Strings and numbers are copied from the source text, so their spelling never changes.</summary>
    public static class JsonWriter
    {
        public static string Write(ParseResult doc, WriteOptions options)
        {
            if (doc.Root == null) throw new InvalidOperationException("Nothing to write.");
            var sb = new StringBuilder(doc.Text.Length + 16);
            new Emitter(doc.Text, options, sb).Node(doc.Root, 0);
            return sb.ToString();
        }

        private sealed class Emitter
        {
            private readonly string _t;
            private readonly WriteOptions _o;
            private readonly StringBuilder _sb;

            public Emitter(string text, WriteOptions o, StringBuilder sb) { _t = text; _o = o; _sb = sb; }

            private void NewLine(int level)
            {
                if (_o.Indent == null) return;
                _sb.Append('\n');
                for (var i = 0; i < level; i++) _sb.Append(_o.Indent);
            }

            // Recursion depth is bounded by the parser's depth limit (1000), which is safe.
            public void Node(JsonNode n, int level)
            {
                switch (n.Kind)
                {
                    case JsonKind.Object:
                        Container(n, level, '{', '}', true);
                        break;
                    case JsonKind.Array:
                        Container(n, level, '[', ']', false);
                        break;
                    case JsonKind.String:
                        Str(n);
                        break;
                    default:
                        _sb.Append(_t, n.Start, n.Length);
                        break;
                }
            }

            private void Str(JsonNode n)
            {
                if (!_o.EscapeNonAscii) { _sb.Append(_t, n.Start, n.Length); return; }
                for (var i = n.Start; i < n.Start + n.Length; i++)
                {
                    var c = _t[i];
                    if (c > '\u007f') _sb.Append("\\u").Append(((int)c).ToString("x4"));
                    else _sb.Append(c);
                }
            }

            private void Container(JsonNode n, int level, char open, char close, bool isObject)
            {
                var step = isObject ? 2 : 1;
                var count = n.Children.Count / step;
                _sb.Append(open);
                if (count == 0) { _sb.Append(close); return; }
                IEnumerable<int> order = Enumerable.Range(0, count);
                if (isObject && _o.SortKeys && count > 1)
                {
                    var keys = new string[count];
                    for (var i = 0; i < count; i++) keys[i] = JsonParser.DecodeString(_t, n.Children[i * 2]);
                    order = order.OrderBy(i => keys[i], StringComparer.Ordinal).ToList(); // OrderBy is stable: duplicate keys keep their order
                }
                var first = true;
                foreach (var i in order)
                {
                    if (!first) _sb.Append(',');
                    first = false;
                    NewLine(level + 1);
                    if (isObject)
                    {
                        Str(n.Children[i * 2]);
                        _sb.Append(_o.Indent == null ? ":" : ": ");
                        Node(n.Children[i * 2 + 1], level + 1);
                    }
                    else Node(n.Children[i], level + 1);
                }
                NewLine(level);
                _sb.Append(close);
            }
        }
    }
}
