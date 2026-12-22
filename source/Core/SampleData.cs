using System;
using System.Security.Cryptography;
using System.Text;

namespace JwtDecoder.Core
{
    /// <summary>Made-up tokens for screenshots (WUH_SAMPLE). Nothing here is real.</summary>
    public static class SampleData
    {
        public const string Secret = "example-secret-not-real";

        public static string Make(bool expired, DateTime nowUtc)
        {
            long Unix(DateTime t) => (long)(t - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
            var now = new DateTime(nowUtc.Year, nowUtc.Month, nowUtc.Day, nowUtc.Hour, nowUtc.Minute, 0, DateTimeKind.Utc);
            var iat = expired ? now.AddHours(-27) : now.AddHours(-1);
            var exp = expired ? now.AddHours(-3) : now.AddDays(2).AddHours(1);
            var header = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
            var payload = "{\"iss\":\"https://login.example.com\",\"sub\":\"user-1042\",\"aud\":\"example-api\",\"name\":\"Alex Example\",\"scope\":\"read:orders\"," +
                          "\"iat\":" + Unix(iat) + ",\"nbf\":" + Unix(iat) + ",\"exp\":" + Unix(exp) + ",\"jti\":\"4b1f-example\"}";
            var input = Base64Url.Encode(header) + "." + Base64Url.Encode(payload);
            using (var h = new HMACSHA256(Encoding.UTF8.GetBytes(Secret)))
                return input + "." + Base64Url.Encode(h.ComputeHash(Encoding.ASCII.GetBytes(input)));
        }
    }
}
