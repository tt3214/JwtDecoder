using System;
using JwtDecoder.UI;
using WUH.Shared;

namespace JwtDecoder
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args) => UtilityForm.RunApp("JWT Decoder", () => new MainForm());
    }
}
