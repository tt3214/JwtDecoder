using System;
using System.Drawing;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using JwtDecoder.Core;
using WUH.Shared;

namespace JwtDecoder.UI
{
    public sealed class MainForm : UtilityForm
    {
        private const string AppName = "JWT Decoder";

        private readonly StatusPanel _status;
        private readonly TextBox _input;
        private readonly TextBox _header;
        private readonly TextBox _payload;
        private readonly Label _warnings;
        private readonly Label _timeSummary;
        private readonly ThemedListView _claims;
        private readonly Label _sigInfo;
        private readonly Label _keyLabel;
        private readonly TextBox _key;
        private readonly CheckBox _keyBase64;
        private readonly Label _sigResult;
        private readonly Button _paste;
        private readonly Button _clear;
        private readonly Button _copyHeader;
        private readonly Button _copyPayload;
        private readonly Timer _tick;

        private JwtResult _token;

        public MainForm() : base(AppName, "Decode a JSON Web Token and check its times and signature. Nothing leaves this PC.", 900)
        {
            var sample = Environment.GetEnvironmentVariable("WUH_SAMPLE");

            _status = NewStatusPanel();
            _status.Visible = false;
            _status.Margin = new Padding(0, S(4), 0, S(8));

            Root.Controls.Add(FieldLabel("Token (a header.payload.signature text, or \"Bearer \u2026\")"));
            _input = NewBox(ContentWidth, S(74), false, "JWT input", true);
            _input.Margin = new Padding(0, 0, 0, S(6));
            Root.Controls.Add(_input);

            _paste = SecondaryButton("Paste", 80);
            _clear = SecondaryButton("Clear", 80);
            var top = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, S(2)) };
            foreach (var b in new[] { _paste, _clear }) { b.Margin = new Padding(0, 0, S(8), 0); top.Controls.Add(b); }
            Root.Controls.Add(top);
            Root.Controls.Add(_status);

            var boxWidth = (ContentWidth - S(12)) / 2;
            _header = NewBox(boxWidth, S(156), true, "Decoded header", false);
            _payload = NewBox(boxWidth, S(156), true, "Decoded payload", false);
            var grid = new TableLayoutPanel { ColumnCount = 2, RowCount = 2, AutoSize = true, Margin = new Padding(0, 0, 0, S(4)) };
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, boxWidth + S(12)));
            grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, boxWidth));
            var hl = FieldLabel("Header"); hl.Margin = new Padding(0, S(2), 0, S(2));
            var pl = FieldLabel("Payload"); pl.Margin = new Padding(0, S(2), 0, S(2));
            _header.Margin = new Padding(0, 0, S(12), 0);
            _payload.Margin = Padding.Empty;
            grid.Controls.Add(hl, 0, 0);
            grid.Controls.Add(pl, 1, 0);
            grid.Controls.Add(_header, 0, 1);
            grid.Controls.Add(_payload, 1, 1);
            Root.Controls.Add(grid);

            _warnings = new Label { AutoSize = true, MaximumSize = new Size(ContentWidth, 0), ForeColor = Theme.Warning, Font = new Font("Segoe UI", 8.75f), Margin = new Padding(0, 0, 0, S(4)), UseMnemonic = false, Visible = false };
            Root.Controls.Add(_warnings);

            var claimsHead = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = Padding.Empty };
            var cl = FieldLabel("Claims");
            cl.Margin = new Padding(0, S(2), S(14), S(2));
            _timeSummary = new Label { AutoSize = true, Font = new Font("Segoe UI Semibold", 9.75f), Margin = new Padding(0, S(6), 0, S(2)), UseMnemonic = false, Text = " " };
            claimsHead.Controls.Add(cl);
            claimsHead.Controls.Add(_timeSummary);
            Root.Controls.Add(claimsHead);

            _claims = new ThemedListView(Theme) { Size = new Size(ContentWidth, S(166)), Font = new Font("Segoe UI", 9f), AccessibleName = "Claims", Margin = new Padding(0, 0, 0, S(4)), TabStop = false };
            _claims.Columns.Add("Claim", S(52));
            _claims.Columns.Add("Value", S(250));
            _claims.Columns.Add("Local time", S(138));
            _claims.Columns.Add("UTC", S(162));
            _claims.Columns.Add("Status", S(200));
            Root.Controls.Add(_claims);
            Root.Controls.Add(new Label
            {
                Text = Jwt.ClockSkewNote, AutoSize = true, MaximumSize = new Size(ContentWidth, 0), ForeColor = Theme.MutedText,
                Font = new Font("Segoe UI", 8.25f), Margin = new Padding(0, 0, 0, S(4)), UseMnemonic = false,
            });

            var sigHead = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = Padding.Empty };
            var sl = FieldLabel("Signature");
            sl.Margin = new Padding(0, S(2), S(14), S(2));
            _sigInfo = new Label { AutoSize = true, ForeColor = Theme.MutedText, Margin = new Padding(0, S(6), 0, S(2)), UseMnemonic = false, Text = " " };
            sigHead.Controls.Add(sl);
            sigHead.Controls.Add(_sigInfo);
            Root.Controls.Add(sigHead);

            _keyLabel = new Label { AutoSize = true, ForeColor = Theme.MutedText, Font = new Font("Segoe UI", 8.75f), Margin = new Padding(0, 0, 0, S(2)), UseMnemonic = false, Text = "Optional check: enter the secret or public key to test the signature." };
            _key = NewBox(ContentWidth - S(190), S(46), false, "Secret or public key", false);
            _key.Margin = new Padding(0, 0, S(12), 0);
            _keyBase64 = Option("Secret is Base64");
            _keyBase64.Margin = new Padding(0, S(2), 0, 0);
            var keyRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, S(4)) };
            keyRow.Controls.Add(_key);
            keyRow.Controls.Add(_keyBase64);
            Root.Controls.Add(_keyLabel);
            Root.Controls.Add(keyRow);
            _sigResult = new Label { AutoSize = true, MaximumSize = new Size(ContentWidth, 0), Font = new Font("Segoe UI Semibold", 9.5f), Margin = new Padding(0, 0, 0, S(4)), UseMnemonic = false, Text = " " };
            Root.Controls.Add(_sigResult);

            _copyHeader = SecondaryButton("Copy header", 110);
            _copyPayload = SecondaryButton("Copy payload", 116);
            var close = SecondaryButton("Close");
            Root.Controls.Add(ButtonRow(close, _copyPayload, _copyHeader));
            Root.Controls.Add(FooterLabel(
                "Version " + Version + "  \u00b7  A token is a credential: do not share it. Decoding happens on this PC only. This app saves nothing and sends nothing, and the boxes are cleared when you close it."));

            _input.TextChanged += (s, e) => Decode();
            _key.TextChanged += (s, e) => CheckSignature();
            _keyBase64.CheckedChanged += (s, e) => CheckSignature();
            _paste.Click += (s, e) => PasteText();
            _clear.Click += (s, e) => { _input.Text = ""; _key.Text = ""; _input.Focus(); };
            _copyHeader.Click += (s, e) => CopyText(_header.Text, "Header copied.");
            _copyPayload.Click += (s, e) => CopyText(_payload.Text, "Payload copied.");
            close.Click += (s, e) => Close();
            CancelButton = close;
            FormClosing += (s, e) => { _input.Text = ""; _key.Text = ""; _header.Text = ""; _payload.Text = ""; };

            _tick = new Timer { Interval = 15000 };
            _tick.Tick += (s, e) => { if (_token != null && _token.Ok) Decode(); };
            _tick.Start();

            if (sample != null)
            {
                _key.Text = SampleData.Secret;
                _input.Text = SampleData.Make(sample == "expired", DateTime.UtcNow);
            }
            Decode();
            Shown += (s, e) => _input.Select(0, 0);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) _tick.Dispose();
            base.Dispose(disposing);
        }

        private TextBox NewBox(int width, int height, bool readOnly, string name, bool breakAnywhere) => new TextBox
        {
            Multiline = true,
            ScrollBars = readOnly ? ScrollBars.Both : ScrollBars.Vertical,
            WordWrap = !readOnly,
            ReadOnly = readOnly,
            MaxLength = int.MaxValue,
            Font = new Font("Consolas", 9.5f),
            Size = new Size(width, height),
            BackColor = Theme.InputBackground,
            ForeColor = Theme.Text,
            BorderStyle = BorderStyle.FixedSingle,
            AccessibleName = name,
        };

        private void ShowStatus(StatusKind kind, string message, string detail = null)
        {
            _status.Show(kind, message, detail);
            _status.Visible = true;
        }

        private void Decode()
        {
            var text = _input.Text;
            var r = Jwt.Decode(text, DateTime.UtcNow);
            _token = r;
            _claims.Items.Clear();
            _warnings.Visible = false;
            _timeSummary.Text = " ";
            var empty = text.Trim().Length == 0;
            if (!r.Ok)
            {
                _header.Text = ""; _payload.Text = "";
                if (empty) _status.Visible = false;
                else ShowStatus(empty ? StatusKind.Info : StatusKind.Error, r.Error);
                _sigInfo.Text = " ";
                SetCopyButtons();
                CheckSignature();
                return;
            }
            _header.Text = r.HeaderText.Replace("\n", "\r\n");
            _payload.Text = (r.PayloadText ?? "").Replace("\n", "\r\n");
            if (r.IsJwe)
            {
                ShowStatus(StatusKind.Info, "This is an encrypted token (JWE, five parts).",
                    "Its contents are encrypted, so they cannot be read without the decryption key. Only the header is readable" + (r.Alg != null ? " (key algorithm " + r.Alg + ")." : "."));
                _payload.Text = "(encrypted)";
            }
            else if (r.AlgNone)
                ShowStatus(StatusKind.Error, "Warning: this token is not signed (alg \"none\").",
                    "Anyone can create or change a token like this. A service that accepts it is not checking who made it.");
            else if (r.PayloadNote != null)
                ShowStatus(StatusKind.Warning, r.PayloadNote);
            else _status.Visible = false;

            var notes = r.Warnings.ToList();
            _warnings.Visible = notes.Count > 0;
            _warnings.Text = string.Join("\n", notes.Select(w => "\u26a0 " + w));

            foreach (var c in r.Claims)
            {
                var status = c.Status == null ? "" : (c.Severity == 3 ? "\u2716 " : c.Severity == 2 ? "\u26a0 " : c.Severity == 1 ? "\u2714 " : "") + c.Status;
                var item = new ListViewItem(c.Name);
                item.SubItems.Add(c.Value);
                item.SubItems.Add(c.Local);
                item.SubItems.Add(c.Utc);
                item.SubItems.Add(status);
                _claims.Items.Add(item);
            }
            _timeSummary.Text = r.TimeSummary ?? " ";
            _timeSummary.ForeColor = r.TimeSeverity == 3 ? Theme.Error : r.TimeSeverity == 2 ? Theme.Warning : Theme.Success;
            _sigInfo.Text = r.IsJwe ? "" : "Signature length: " + Jwt.FormatSize(r.SignatureBytes) + (r.Alg != null ? "  \u00b7  Algorithm: " + r.Alg : "");
            SetCopyButtons();
            CheckSignature();
        }

        private void SetCopyButtons()
        {
            var ok = _token != null && _token.Ok;
            _copyHeader.Enabled = ok;
            _copyPayload.Enabled = ok && !_token.IsJwe && !string.IsNullOrEmpty(_token.PayloadText);
            _clear.Enabled = _input.TextLength > 0 || _key.TextLength > 0;
        }

        private void CheckSignature()
        {
            var r = _token;
            _clear.Enabled = _input.TextLength > 0 || _key.TextLength > 0;
            if (r == null || !r.Ok || r.IsJwe)
            {
                _sigResult.Text = " ";
                _key.Enabled = _keyBase64.Enabled = r == null || !r.Ok ? true : false;
                _keyLabel.Text = r != null && r.IsJwe ? "Signature checks do not apply to an encrypted token." : "Optional check: enter the secret or public key to test the signature.";
                return;
            }
            var rsa = r.Alg != null && (r.Alg.StartsWith("RS") || r.Alg.StartsWith("PS"));
            _keyBase64.Enabled = !rsa;
            _key.Enabled = true;
            _keyLabel.Text = r.AlgNone ? "No key is needed: this token has no signature to check."
                : rsa ? "Optional check: paste the PEM public key (-----BEGIN PUBLIC KEY-----). Never paste a private key."
                : "Optional check: enter the shared secret, as text or Base64.";
            var res = Signature.Check(r, _key.Text, _keyBase64.Checked);
            _sigResult.Text = (res.State == SigState.Verified ? "\u2714 " : res.State == SigState.Mismatch || res.State == SigState.Unsigned ? "\u2716 " : res.State == SigState.NotChecked ? "" : "\u26a0 ") + res.Message;
            _sigResult.ForeColor = res.State == SigState.Verified ? Theme.Success
                : res.State == SigState.Mismatch || res.State == SigState.Unsigned ? Theme.Error
                : res.State == SigState.NotChecked ? Theme.MutedText : Theme.Warning;
        }

        private void PasteText()
        {
            string text;
            try { text = Clipboard.ContainsText() ? Clipboard.GetText() : null; }
            catch (ExternalException) { ShowStatus(StatusKind.Warning, "Windows would not let this program read the clipboard.", "Try again in a moment."); return; }
            if (string.IsNullOrEmpty(text)) { ShowStatus(StatusKind.Info, "The clipboard has no text."); return; }
            _input.Text = text;
        }

        private void CopyText(string text, string done)
        {
            if (string.IsNullOrEmpty(text)) return;
            try
            {
                Clipboard.SetText(text);
                ShowStatus(StatusKind.Success, done);
            }
            catch (ExternalException) { ShowStatus(StatusKind.Warning, "Windows would not let this program use the clipboard.", "Try again in a moment."); }
        }
    }
}
