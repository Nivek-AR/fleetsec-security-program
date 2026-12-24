using System.Security.Cryptography;
using System.Text;

namespace FleetSec.Api.Secure;

/// <summary>
/// Loads and validates the JWT HS256 signing key for FleetSec.Api.Secure.
/// Secure refuses to start unless the key is supplied from outside the repository, provides at least
/// 256 bits of real key material (measured in bytes of key material, never in characters) and is not
/// a known or development value. There is no fallback key in the source.
/// </summary>
public static class JwtKey
{
    /// <summary>Minimum key material size in bytes (256 bits).</summary>
    public const int MinimumKeyBytes = 32;

    /// <summary>Minimum number of distinct byte values required (rejects low-entropy keys).</summary>
    public const int MinimumDistinctBytes = 8;

    private static readonly string[] KnownWeakKeys =
    {
        "fleetsec-local-dev-signing-key-0123456789abcdef",
        "changeme",
        "change-me",
        "secret",
        "development",
        "dev-signing-key",
        "your-256-bit-secret",
        "supersecret",
        "password",
        "test",
    };

    /// <summary>Reads the key from JWT_SIGNING_KEY or JWT_SIGNING_KEY_FILE and validates it.</summary>
    public static byte[] Load()
    {
        var raw = Environment.GetEnvironmentVariable("JWT_SIGNING_KEY");
        if (string.IsNullOrWhiteSpace(raw))
        {
            var file = Environment.GetEnvironmentVariable("JWT_SIGNING_KEY_FILE");
            if (!string.IsNullOrWhiteSpace(file) && File.Exists(file))
            {
                raw = File.ReadAllText(file);
            }
        }

        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException(
                "JWT signing key not supplied: set JWT_SIGNING_KEY or JWT_SIGNING_KEY_FILE. Secure refuses to start without it.");
        }

        return Validate(raw.Trim());
    }

    /// <summary>Validates one candidate signing key and returns its key material.</summary>
    public static byte[] Validate(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new InvalidOperationException("JWT signing key is empty.");
        }

        var trimmed = value.Trim();
        if (IsKnownWeak(trimmed))
        {
            throw new InvalidOperationException("JWT signing key is a known or development key; Secure refuses to start.");
        }

        var material = DecodeMaterial(trimmed);
        if (material.Length < MinimumKeyBytes)
        {
            throw new InvalidOperationException(
                $"JWT signing key provides {material.Length * 8} bits of key material ({material.Length} bytes); " +
                $"at least {MinimumKeyBytes * 8} bits ({MinimumKeyBytes} bytes, measured in bytes) are required.");
        }

        var distinct = material.Distinct().Count();
        if (distinct < MinimumDistinctBytes)
        {
            throw new InvalidOperationException(
                $"JWT signing key has too little entropy ({distinct} distinct byte values); Secure refuses to start.");
        }

        return material;
    }

    private static byte[] DecodeMaterial(string value)
    {
        // Keys are expected in base64 / base64url (32 random bytes -> 43-44 characters). Any other
        // shape is measured as raw UTF-8 bytes, so a 32-character ASCII string is 32 bytes, not 256 bits.
        var normalized = value.Replace('-', '+').Replace('_', '/');
        switch (normalized.Length % 4)
        {
            case 2: normalized += "=="; break;
            case 3: normalized += "="; break;
        }

        var looksLikeBase64 = normalized.Length % 4 == 0 &&
                              normalized.All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=');
        if (looksLikeBase64)
        {
            try
            {
                var decoded = Convert.FromBase64String(normalized);
                if (decoded.Length > 0)
                {
                    return decoded;
                }
            }
            catch (FormatException)
            {
                // fall through to raw bytes
            }
        }

        return Encoding.UTF8.GetBytes(value);
    }

    private static bool IsKnownWeak(string value)
    {
        var candidate = Encoding.UTF8.GetBytes(value);
        foreach (var known in KnownWeakKeys)
        {
            if (CryptographicOperations.FixedTimeEquals(candidate, Encoding.UTF8.GetBytes(known)))
            {
                return true;
            }
        }

        return false;
    }
}
