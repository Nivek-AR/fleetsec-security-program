using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace FleetSec.Api.Vulnerable;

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

    /// <summary>
    /// V-02 (intentional): a token whose header declares <c>alg: none</c> is trusted without any
    /// signature verification, so a forged payload becomes a valid session.
    /// </summary>
    public static AuthPrincipal? Validate(string token)
    {
        var parts = token.Split('.');
        if (parts.Length < 2)
        {
            return null;
        }

        JsonDocument headerDoc;
        JsonDocument payloadDoc;
        try
        {
            headerDoc = JsonDocument.Parse(Decode(parts[0]));
            payloadDoc = JsonDocument.Parse(Decode(parts[1]));
        }
        catch (Exception)
        {
            return null;
        }

        using (headerDoc)
        using (payloadDoc)
        {
            var alg = headerDoc.RootElement.TryGetProperty("alg", out var algElement) ? algElement.GetString() : null;

            if (string.Equals(alg, "none", StringComparison.OrdinalIgnoreCase))
            {
                return ToPrincipal(payloadDoc.RootElement);
            }

            if (parts.Length != 3 || !string.Equals(alg, "HS256", StringComparison.Ordinal))
            {
                return null;
            }

            var expected = Sign(Encoding.UTF8.GetBytes(parts[0] + "." + parts[1]));
            byte[] provided;
            try
            {
                provided = Decode(parts[2]);
            }
            catch (Exception)
            {
                return null;
            }

            return CryptographicOperations.FixedTimeEquals(expected, provided)
                ? ToPrincipal(payloadDoc.RootElement)
                : null;
        }
    }

    private static AuthPrincipal? ToPrincipal(JsonElement payload)
    {
        if (!payload.TryGetProperty("exp", out var expElement) || !expElement.TryGetInt64(out var exp))
        {
            return null;
        }

        if (exp <= DateTimeOffset.UtcNow.ToUnixTimeSeconds())
        {
            return null;
        }

        var sub = payload.TryGetProperty("sub", out var subElement) ? subElement.GetString() : null;
        var username = payload.TryGetProperty("username", out var userElement) ? userElement.GetString() : null;
        var role = payload.TryGetProperty("role", out var roleElement) ? roleElement.GetString() : null;
        if (sub is null || username is null || role is null || !int.TryParse(sub, out var id))
        {
            return null;
        }

        return new AuthPrincipal(id, username, role);
    }

    private static byte[] Sign(string unsigned) =>
        HMACSHA256.HashData(Encoding.UTF8.GetBytes(SigningKey), Encoding.UTF8.GetBytes(unsigned));

    private static byte[] Sign(byte[] unsigned) =>
        HMACSHA256.HashData(Encoding.UTF8.GetBytes(SigningKey), unsigned);

    private static string Encode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Decode(string value)
    {
        var padded = value.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }

        return Convert.FromBase64String(padded);
    }
}
