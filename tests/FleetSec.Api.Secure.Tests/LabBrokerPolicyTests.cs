using System.Net;
using FleetSec.Lab.Protocol;

namespace FleetSec.Api.Secure.Tests;

public class LabBrokerPolicyTests
{
    private const string Spec =
        "secure@203.0.113.131=jwt-signing-key,account-hmac-key,fleetpay-api-key;sims-secure@203.0.113.132=fleetpay-api-key";

    [Fact]
    public void Explicit_map_allows_only_the_consumers_configured_secrets()
    {
        var policy = BrokerIdentityPolicy.Parse(Spec);

        Assert.True(policy.TryResolveIdentity(IPAddress.Parse("203.0.113.131"), out var secure));
        Assert.Equal("secure", secure);
        Assert.True(policy.IsAllowed(secure, "jwt-signing-key"));
        Assert.True(policy.IsAllowed(secure, "account-hmac-key"));
        Assert.True(policy.IsAllowed(secure, "fleetpay-api-key"));
        Assert.False(policy.IsAllowed(secure, "unknown-secret"));

        Assert.True(policy.TryResolveIdentity(IPAddress.Parse("203.0.113.132"), out var sims));
        Assert.Equal("sims-secure", sims);
        Assert.True(policy.IsAllowed(sims, "fleetpay-api-key"));
        Assert.False(policy.IsAllowed(sims, "jwt-signing-key"));
        Assert.False(policy.IsAllowed(sims, "account-hmac-key"));
    }

    [Fact]
    public void Unknown_addresses_and_identities_are_denied_by_default()
    {
        var policy = BrokerIdentityPolicy.Parse(Spec);

        Assert.False(policy.TryResolveIdentity(IPAddress.Parse("203.0.113.199"), out _));
        Assert.False(policy.TryResolveIdentity(IPAddress.Parse("203.0.113.130"), out _));
        Assert.False(policy.IsAllowed("secure", "not-allowed"));
        Assert.False(policy.IsAllowed("unknown", "jwt-signing-key"));
        Assert.False(BrokerIdentityPolicy.Parse("").TryResolveIdentity(IPAddress.Parse("203.0.113.131"), out _));
    }

    [Fact]
    public void IPv4_mapped_source_address_is_normalized_for_identity_mapping()
    {
        var policy = BrokerIdentityPolicy.Parse(Spec);

        Assert.True(policy.TryResolveIdentity(IPAddress.Parse("::ffff:203.0.113.131"), out var identity));
        Assert.Equal("secure", identity);
    }

    [Fact]
    public void Malformed_or_duplicate_identity_maps_fail_closed()
    {
        Assert.Throws<FormatException>(() => BrokerIdentityPolicy.Parse("secure=203.0.113.131=jwt-signing-key"));
        Assert.Throws<FormatException>(() => BrokerIdentityPolicy.Parse("secure@bad-ip=jwt-signing-key"));
        Assert.Throws<FormatException>(() => BrokerIdentityPolicy.Parse("secure@203.0.113.131="));
        Assert.Throws<FormatException>(() =>
            BrokerIdentityPolicy.Parse("a@203.0.113.131=x;a@203.0.113.132=y"));
        Assert.Throws<FormatException>(() =>
            BrokerIdentityPolicy.Parse("a@203.0.113.131=x;b@203.0.113.131=y"));
    }
}
