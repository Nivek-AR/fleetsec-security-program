using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace FleetSec.Api.Secure;

internal sealed record AuthPrincipal(int Id, string Username, string Role);

/// <summary>
/// HS256 token issuance. The signing key is configured once at startup from JwtKey.Load();
/// there is no fallback or development key in the source.
/// </summary>
internal static class Jwt
{
    private static byte[]? _signingKey;

    public static void Configure(byte[] signingKey)
    {
        ArgumentNullException.ThrowIfNull(signingKey);
        if (signingKey.Length < JwtKey.MinimumKeyBytes)
        {
            throw new ArgumentException("JWT signing key is too short.", nameof(signingKey));
        }

        _signingKey = signingKey;
    }

    public static byte[] SigningKey =>
        _signingKey ?? throw new InvalidOperationException("JWT signing key was not configured.");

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
        HMACSHA256.HashData(SigningKey, Encoding.UTF8.GetBytes(unsigned));

    private static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
}
