using FleetSec.Api.Secure;

namespace FleetSec.Api.Secure.Tests;

public class RedirectGuardTests
{
    [Theory]
    [InlineData("/\\evil.example")]
    [InlineData("\\\\evil.example")]
    [InlineData("//evil.example")]
    [InlineData("///evil.example")]
    [InlineData("/%5Cevil.example")]
    [InlineData("/%2Fevil.example")]
    [InlineData("/%09/evil.example")]
    [InlineData("/%2509/evil.example")]
    [InlineData("https://evil.example/phish")]
    [InlineData("http://evil.example")]
    [InlineData("javascript:alert(1)")]
    [InlineData("data:text/html,<script>alert(1)</script>")]
    [InlineData("/..//evil.example")]
    [InlineData("/%2e%2e/evil.example")]
    [InlineData("evil.example")]
    [InlineData("\\\\evil.example\\x")]
    public void Rejects_every_open_redirect_variant(string candidate)
    {
        Assert.False(RedirectGuard.IsSafeLocal(candidate, out _));
    }

    [Theory]
    [InlineData("/api/v1/health", "/api/v1/health")]
    [InlineData("/fleet/vehicles/FLT001", "/fleet/vehicles/FLT001")]
    [InlineData("/dashboard?tab=1", "/dashboard?tab=1")]
    [InlineData("/", "/")]
    [InlineData("", "/")]
    [InlineData(null, "/")]
    public void Accepts_legitimate_local_paths(string? candidate, string expected)
    {
        Assert.True(RedirectGuard.IsSafeLocal(candidate, out var target));
        Assert.Equal(expected, target);
    }
}
