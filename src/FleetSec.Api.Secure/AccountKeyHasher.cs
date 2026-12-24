using System.Security.Cryptography;
using System.Text;

namespace FleetSec.Api.Secure;

/// <summary>
/// Derives the per-account rate-limit key: the username is normalized (trim + NFKC + lower
/// invariant) and protected with HMAC-SHA256 using its own key, separate from the JWT signing
/// key. The normalized username is never stored or logged; only the truncated HMAC is used.
/// </summary>
public sealed class AccountKeyHasher
{
    public const int MinimumKeyBytes = 32;
    public const int MinimumDistinctBytes = 8;
    private const int HashBytes = 16;

    private readonly byte[] _key;

    public AccountKeyHasher(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length < MinimumKeyBytes)
        {
            throw new InvalidOperationException(
                $"AUTH_ACCOUNT_HMAC_KEY provides {key.Length * 8} bits of key material; at least {MinimumKeyBytes * 8} bits are required.");
        }

        if (key.Distinct().Count() < MinimumDistinctBytes)
        {
            throw new InvalidOperationException("AUTH_ACCOUNT_HMAC_KEY has too little entropy; Secure refuses to start.");
        }

        _key = key.ToArray();
    }

    /// <summary>Loads the account HMAC key from AUTH_ACCOUNT_HMAC_KEY(_FILE|_URL).</summary>
    public static AccountKeyHasher Load(byte[]? jwtSigningKey = null)
    {
        var raw = SecretSource.Read("AUTH_ACCOUNT_HMAC_KEY");
        if (string.IsNullOrWhiteSpace(raw))
        {
            throw new InvalidOperationException(
                "AUTH_ACCOUNT_HMAC_KEY not supplied: set AUTH_ACCOUNT_HMAC_KEY, AUTH_ACCOUNT_HMAC_KEY_FILE or AUTH_ACCOUNT_HMAC_KEY_URL. Secure refuses to start without it.");
        }

        var material = DecodeMaterial(raw.Trim());
        if (jwtSigningKey is not null && material.Length == jwtSigningKey.Length &&
            CryptographicOperations.FixedTimeEquals(material, jwtSigningKey))
        {
            throw new InvalidOperationException(
                "AUTH_ACCOUNT_HMAC_KEY must be a separate key, never the JWT signing key.");
        }

        return new AccountKeyHasher(material);
    }

    public static string NormalizeUsername(string? username) =>
        (username ?? string.Empty).Trim().Normalize(NormalizationForm.FormKC).ToLowerInvariant();

    public string HashUsername(string? username)
    {
        var normalized = NormalizeUsername(username);
        var mac = HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(mac.AsSpan(0, HashBytes));
    }

    private static byte[] DecodeMaterial(string value)
    {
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
}
