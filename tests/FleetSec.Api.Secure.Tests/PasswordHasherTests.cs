using FleetSec.Api.Secure;

namespace FleetSec.Api.Secure.Tests;

public class PasswordHasherTests
{
    private const string Password = "FleetSec!Demo2026";

    [Fact]
    public void Default_hash_stores_algorithm_iterations_and_parameters()
    {
        var stored = PasswordHasher.Hash(Password);

        var parts = stored.Split('$');
        Assert.Equal(4, parts.Length);
        Assert.Equal(PasswordHasher.Algorithm, parts[0]);
        Assert.Equal("600000", parts[1]);
        Assert.True(PasswordHasher.Verify(Password, stored, out var needsRehash));
        Assert.False(needsRehash);
    }

    [Fact]
    public void Same_password_for_two_accounts_yields_different_hashes_and_salts()
    {
        var first = PasswordHasher.Hash(Password);
        var second = PasswordHasher.Hash(Password);

        Assert.NotEqual(first, second);
        Assert.NotEqual(first.Split('$')[2], second.Split('$')[2]);
        Assert.NotEqual(first.Split('$')[3], second.Split('$')[3]);
        Assert.True(PasswordHasher.Verify(Password, first));
        Assert.True(PasswordHasher.Verify(Password, second));
    }

    [Fact]
    public void Correct_password_verifies_and_wrong_password_does_not()
    {
        var stored = PasswordHasher.Hash(Password);

        Assert.True(PasswordHasher.Verify(Password, stored));
        Assert.False(PasswordHasher.Verify("FleetSec!Demo2027", stored));
        Assert.False(PasswordHasher.Verify("", stored));
        Assert.False(PasswordHasher.Verify(null, stored));
    }

    [Fact]
    public void Verify_honours_the_parameters_stored_with_the_hash()
    {
        // Stored with 1.000 iterations: Verify must use 1.000 (not the 600.000 default), otherwise
        // the derived hash would not match.
        var legacy = PasswordHasher.Hash(Password, iterations: 1_000, saltBytes: 8, hashBytes: 16);

        Assert.StartsWith("pbkdf2-sha256$1000$", legacy);
        Assert.True(PasswordHasher.Verify(Password, legacy, out var needsRehash));
        Assert.True(needsRehash);
        Assert.False(PasswordHasher.Verify("wrong-password", legacy));
    }

    [Fact]
    public void Rehash_after_successful_verification_upgrades_to_current_defaults()
    {
        var legacy = PasswordHasher.Hash(Password, iterations: 1_000);
        Assert.True(PasswordHasher.Verify(Password, legacy, out var needsRehash));
        Assert.True(needsRehash);

        var upgraded = PasswordHasher.Hash(Password);

        Assert.True(PasswordHasher.Verify(Password, upgraded, out var stillNeedsRehash));
        Assert.False(stillNeedsRehash);
    }

    [Fact]
    public void Unknown_algorithm_or_malformed_hash_is_rejected()
    {
        var stored = PasswordHasher.Hash(Password, iterations: 1_000);
        var parts = stored.Split('$');

        Assert.False(PasswordHasher.Verify(Password, $"pbkdf2-sha1${parts[1]}${parts[2]}${parts[3]}"));
        Assert.False(PasswordHasher.Verify(Password, "not-a-hash"));
        Assert.False(PasswordHasher.Verify(Password, $"{parts[0]}${parts[1]}${parts[2]}"));
        Assert.False(PasswordHasher.Verify(Password, $"{parts[0]}$0${parts[2]}${parts[3]}"));
        Assert.False(PasswordHasher.Verify(Password, $"{parts[0]}${parts[1]}${parts[2]}${parts[3]}AA"));
        Assert.False(PasswordHasher.Verify(Password, null));
    }

    [Fact]
    public void Tampered_hash_does_not_verify()
    {
        var stored = PasswordHasher.Hash(Password, iterations: 1_000);
        var parts = stored.Split('$');
        var hash = parts[3].ToCharArray();
        hash[0] = hash[0] == 'A' ? 'B' : 'A';
        var tampered = $"{parts[0]}${parts[1]}${parts[2]}${new string(hash)}";

        Assert.False(PasswordHasher.Verify(Password, tampered));
    }

    [Fact]
    public void Out_of_range_parameters_are_rejected()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordHasher.Hash(Password, iterations: 0));
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordHasher.Hash(Password, iterations: 1_000, saltBytes: 4));
        Assert.Throws<ArgumentOutOfRangeException>(() => PasswordHasher.Hash(Password, iterations: 1_000, hashBytes: 8));
    }
}
