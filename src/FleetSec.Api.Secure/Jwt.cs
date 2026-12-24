using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace FleetSec.Api.Secure;

internal sealed record AuthPrincipal(int Id, string Username, string Role);

internal static class Jwt
{
    public static string SigningKey =>
        Environment.GetEnvironmentVariable("JWT_SIGNING_KEY") ?? "fleetsec-local-dev-signing-key-0123456789abcdef";

    public static string Issue(int id, string username, string role, int ttlSeconds = 3600)
    {
        var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var header = Encode(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["alg"] = "HS256",
            ["typ"] = "JWT",
        }));
        var payload = Encode(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["sub"] = id.ToString(),
            ["username"] = username,
            ["role"] = role,
            ["iss"] = "fleetsec",
            ["aud"] = "fleetsec-api",
            ["iat"] = now,
            ["exp"] = now + ttlSeconds,
        }));
        var unsigned = header + "." + payload;
        return unsigned + "." + Encode(Sign(unsigned));
    }

    private static byte[] Sign(string unsigned) =>
        HMACSHA256.HashData(Encoding.UTF8.GetBytes(SigningKey), Encoding.UTF8.GetBytes(unsigned));

    private static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
