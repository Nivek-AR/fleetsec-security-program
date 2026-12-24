using System.Security.Cryptography;
using FleetSec.Api.Secure;

namespace FleetSec.Api.Secure.Tests;

public class JwtKeyTests
{
    private static string RandomBase64(int bytes) => Convert.ToBase64String(RandomNumberGenerator.GetBytes(bytes));

    [Fact]
    public void Accepts_a_256_bit_random_key_in_base64()
    {
        var material = JwtKey.Validate(RandomBase64(32));

        Assert.Equal(32, material.Length);
    }

    [Fact]
    public void Accepts_a_384_bit_random_key_in_base64url()
    {
        var raw = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48)).Replace('+', '-').Replace('/', '_').TrimEnd('=');

        var material = JwtKey.Validate(raw);

        Assert.Equal(48, material.Length);
    }

    [Fact]
    public void Rejects_missing_or_empty_key()
    {
        Assert.Throws<InvalidOperationException>(() => JwtKey.Validate(null));
        Assert.Throws<InvalidOperationException>(() => JwtKey.Validate(""));
        Assert.Throws<InvalidOperationException>(() => JwtKey.Validate("   "));
    }

    [Fact]
    public void Rejects_short_character_strings_that_are_not_256_bits()
    {
        // 31 ASCII characters: 31 bytes of raw material when not base64 (here it is base64-url
        // shaped, so it decodes to 23 bytes) -> below 32 bytes either way.
        Assert.Throws<InvalidOperationException>(() => JwtKey.Validate(new string('x', 31)));
        // 12 characters = 96 bits.
        Assert.Throws<InvalidOperationException>(() => JwtKey.Validate("abcdefghijkl"));
    }

    [Fact]
    public void Rejects_base64_of_fewer_than_32_bytes_even_when_the_string_is_long()
    {
        // 24 random bytes -> 32 base64 characters (long string, only 192 bits of material).
        var weak = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24));

        Assert.Equal(32, weak.Length);
        Assert.Throws<InvalidOperationException>(() => JwtKey.Validate(weak));
    }

    [Fact]
    public void Rejects_known_and_development_keys()
    {
        Assert.Throws<InvalidOperationException>(() =>
            JwtKey.Validate("fleetsec-local-dev-signing-key-0123456789abcdef"));
        Assert.Throws<InvalidOperationException>(() => JwtKey.Validate("changeme"));
        Assert.Throws<InvalidOperationException>(() => JwtKey.Validate("supersecret"));
    }

    [Fact]
    public void Rejects_low_entropy_material_even_when_it_is_long_enough()
    {
        // 64 bytes of the same value: long enough, almost no entropy.
        var repeating = Convert.ToBase64String(Enumerable.Repeat((byte)0x41, 64).ToArray());

        Assert.Throws<InvalidOperationException>(() => JwtKey.Validate(repeating));
    }

    [Fact]
    public void Load_reads_the_key_from_the_configured_file_and_fails_when_absent()
    {
        var originalEnv = Environment.GetEnvironmentVariable("JWT_SIGNING_KEY");
        var originalFile = Environment.GetEnvironmentVariable("JWT_SIGNING_KEY_FILE");
        var path = Path.Combine(Path.GetTempPath(), $"fleetsec-jwt-{Guid.NewGuid():N}.key");
        try
        {
            Environment.SetEnvironmentVariable("JWT_SIGNING_KEY", null);
            Environment.SetEnvironmentVariable("JWT_SIGNING_KEY_FILE", null);
            Assert.Throws<InvalidOperationException>(() => JwtKey.Load());

            var expected = RandomNumberGenerator.GetBytes(32);
            File.WriteAllText(path, Convert.ToBase64String(expected));
            Environment.SetEnvironmentVariable("JWT_SIGNING_KEY_FILE", path);
            Assert.Equal(expected, JwtKey.Load());
        }
        finally
        {
            Environment.SetEnvironmentVariable("JWT_SIGNING_KEY", originalEnv);
            Environment.SetEnvironmentVariable("JWT_SIGNING_KEY_FILE", originalFile);
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
    }
}
