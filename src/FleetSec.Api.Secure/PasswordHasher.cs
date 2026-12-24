using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace FleetSec.Api.Secure;

/// <summary>
/// Password hashing for FleetSec.Api.Secure: PBKDF2-HMAC-SHA256 with 600.000 iterations and a
/// cryptographically random salt per password. The stored representation carries the algorithm and
/// its parameters so they can be raised later without breaking existing hashes:
///   <c>pbkdf2-sha256$&lt;iterations&gt;$&lt;base64url salt&gt;$&lt;base64url hash&gt;</c>
/// </summary>
public static class PasswordHasher
{
    public const string Algorithm = "pbkdf2-sha256";
    public const int DefaultIterations = 600_000;
    public const int SaltBytes = 16;
    public const int HashBytes = 32;

    private const int MinIterations = 1;
    private const int MaxIterations = 10_000_000;
    private const int MinSaltBytes = 8;
    private const int MaxSaltBytes = 64;
    private const int MinHashBytes = 16;
    private const int MaxHashBytes = 64;

    public static string Hash(string password) => Hash(password, DefaultIterations);

    public static string Hash(string password, int iterations, int saltBytes = SaltBytes, int hashBytes = HashBytes)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (iterations < MinIterations || iterations > MaxIterations)
        {
            throw new ArgumentOutOfRangeException(nameof(iterations));
        }

        if (saltBytes < MinSaltBytes || saltBytes > MaxSaltBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(saltBytes));
        }

        if (hashBytes < MinHashBytes || hashBytes > MaxHashBytes)
        {
            throw new ArgumentOutOfRangeException(nameof(hashBytes));
        }

        var salt = RandomNumberGenerator.GetBytes(saltBytes);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, hashBytes);
        return string.Join(
            '$',
            Algorithm,
            iterations.ToString(CultureInfo.InvariantCulture),
            Base64UrlEncode(salt),
            Base64UrlEncode(hash));
    }

    /// <summary>
    /// Verifies a password against a stored hash, honouring the algorithm and parameters stored
    /// with it. <paramref name="needsRehash"/> is true when the stored parameters are below the
    /// current defaults and the hash should be upgraded after a successful login.
    /// </summary>
    public static bool Verify(string? password, string? stored, out bool needsRehash)
    {
        needsRehash = false;
        if (password is null || !TryParse(stored, out var parsed))
        {
            return false;
        }

        var computed = Rfc2898DeriveBytes.Pbkdf2(
            password,
            parsed.Salt,
            parsed.Iterations,
            HashAlgorithmName.SHA256,
            parsed.Hash.Length);
        var matches = CryptographicOperations.FixedTimeEquals(computed, parsed.Hash);
        if (matches)
        {
            needsRehash = parsed.Iterations < DefaultIterations ||
                          parsed.Salt.Length < SaltBytes ||
                          parsed.Hash.Length < HashBytes;
        }

        return matches;
    }

    public static bool Verify(string? password, string? stored) => Verify(password, stored, out _);

    private static bool TryParse(string? stored, out ParsedHash parsed)
    {
        parsed = default;
        if (string.IsNullOrWhiteSpace(stored))
        {
            return false;
        }

        var parts = stored.Split('$');
        if (parts.Length != 4 || !string.Equals(parts[0], Algorithm, StringComparison.Ordinal))
        {
            return false;
        }

        if (!int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var iterations) ||
            iterations < MinIterations || iterations > MaxIterations)
        {
            return false;
        }

        if (!TryBase64UrlDecode(parts[2], out var salt) || salt.Length < MinSaltBytes || salt.Length > MaxSaltBytes)
        {
            return false;
        }

        if (!TryBase64UrlDecode(parts[3], out var hash) || hash.Length < MinHashBytes || hash.Length > MaxHashBytes)
        {
            return false;
        }

        parsed = new ParsedHash(iterations, salt, hash);
        return true;
    }

    private static string Base64UrlEncode(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static bool TryBase64UrlDecode(string value, out byte[] bytes)
    {
        bytes = Array.Empty<byte>();
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        var normalized = value.Replace('-', '+').Replace('_', '/');
        switch (normalized.Length % 4)
        {
            case 1: return false;
            case 2: normalized += "=="; break;
            case 3: normalized += "="; break;
        }

        try
        {
            bytes = Convert.FromBase64String(normalized);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private readonly record struct ParsedHash(int Iterations, byte[] Salt, byte[] Hash);
}
