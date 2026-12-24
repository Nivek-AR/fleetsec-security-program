using System.Security.Cryptography;
using FleetSec.Api.Secure;

namespace FleetSec.Api.Secure.Tests;

public class AccountKeyHasherTests
{
    private static byte[] Key() => RandomNumberGenerator.GetBytes(32);

    [Fact]
    public void Normalizes_username_and_hashes_it_without_exposing_the_plain_username()
    {
        var hasher = new AccountKeyHasher(Key());

        var hash = hasher.HashUsername("  Conductor.Demo ");
        var same = hasher.HashUsername("conductor.demo");

        Assert.Equal(hash, same);
        Assert.Equal(32, hash.Length);
        Assert.DoesNotContain("conductor", hash, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("demo", hash, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void A_different_separate_key_changes_the_account_key()
    {
        var first = new AccountKeyHasher(Key()).HashUsername("conductor.demo");
        var second = new AccountKeyHasher(Key()).HashUsername("conductor.demo");

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void Rejects_short_or_low_entropy_keys()
    {
        Assert.Throws<InvalidOperationException>(() => new AccountKeyHasher(RandomNumberGenerator.GetBytes(24)));
        Assert.Throws<InvalidOperationException>(() => new AccountKeyHasher(Enumerable.Repeat((byte)0x41, 48).ToArray()));
    }

    [Fact]
    public void Rejects_reusing_the_jwt_signing_key_when_loaded()
    {
        var jwt = RandomNumberGenerator.GetBytes(48);
        var originalKey = Environment.GetEnvironmentVariable("AUTH_ACCOUNT_HMAC_KEY");
        try
        {
            Environment.SetEnvironmentVariable("AUTH_ACCOUNT_HMAC_KEY", Convert.ToBase64String(jwt));
            var ex = Assert.Throws<InvalidOperationException>(() => AccountKeyHasher.Load(jwt));
            Assert.Contains("separate key", ex.Message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AUTH_ACCOUNT_HMAC_KEY", originalKey);
        }
    }
}
