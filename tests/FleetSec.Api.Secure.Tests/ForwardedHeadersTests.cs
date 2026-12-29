using System.Net;
using FleetSec.Api.Secure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace FleetSec.Api.Secure.Tests;

public class ForwardedHeadersTests
{
    private static ForwardedHeadersConfig Config(string proxies = "10.0.0.5", string? networks = null, string? limit = null)
    {
        var env = new Dictionary<string, string?>
        {
            ["TRUSTED_PROXIES"] = proxies,
            ["TRUSTED_PROXY_NETWORKS"] = networks,
            ["FORWARDED_HEADERS_LIMIT"] = limit,
        };
        return ForwardedHeadersConfig.FromEnvironment(name => env.GetValueOrDefault(name))
               ?? throw new InvalidOperationException("config was not created");
    }

    private static async Task<DefaultHttpContext> RunAsync(ForwardedHeadersConfig config, string remote, string? xff)
    {
        var options = new ForwardedHeadersOptions();
        config.ApplyTo(options);
        var middleware = new ForwardedHeadersMiddleware(
            _ => Task.CompletedTask,
            NullLoggerFactory.Instance,
            Options.Create(options));
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse(remote);
        if (xff is not null)
        {
            context.Request.Headers["X-Forwarded-For"] = xff;
        }

        await middleware.Invoke(context);
        return context;
    }

    [Fact]
    public async Task Untrusted_connection_ignores_forged_and_rotated_xff()
    {
        var config = Config(proxies: "10.0.0.5");

        var first = await RunAsync(config, "198.51.100.7", "1.1.1.1");
        var second = await RunAsync(config, "198.51.100.7", "2.2.2.2, 3.3.3.3");

        Assert.Equal("198.51.100.7", first.Connection.RemoteIpAddress!.ToString());
        Assert.Equal("198.51.100.7", second.Connection.RemoteIpAddress!.ToString());
        Assert.Equal("198.51.100.7", ForwardedHeadersConfig.ResolveClientIp(second));
    }

    [Fact]
    public async Task Forged_value_does_not_prevail_over_ip_added_by_trusted_proxy()
    {
        var config = Config(proxies: "10.0.0.5");

        var first = await RunAsync(config, "10.0.0.5", "9.9.9.9, 203.0.113.5");
        var rotated = await RunAsync(config, "10.0.0.5", "8.8.8.8, 203.0.113.5");
        var otherClient = await RunAsync(config, "10.0.0.5", "1.2.3.4, 203.0.113.6");

        Assert.Equal("203.0.113.5", first.Connection.RemoteIpAddress!.ToString());
        Assert.Equal("203.0.113.5", rotated.Connection.RemoteIpAddress!.ToString());
        Assert.Equal("203.0.113.6", otherClient.Connection.RemoteIpAddress!.ToString());
    }

    [Fact]
    public async Task Trusted_network_accepts_proxy_with_in_range_limit()
    {
        var config = Config(proxies: "", networks: "10.0.20.0/24", limit: "4");

        var inside = await RunAsync(config, "10.0.20.7", "9.9.9.9, 203.0.113.9");
        var outside = await RunAsync(config, "10.0.21.7", "9.9.9.9, 203.0.113.9");

        Assert.Equal(4, config.ForwardLimit);
        Assert.Equal("203.0.113.9", inside.Connection.RemoteIpAddress!.ToString());
        Assert.Equal("10.0.21.7", outside.Connection.RemoteIpAddress!.ToString());
    }

    [Theory]
    [InlineData("0")]
    [InlineData("5")]
    [InlineData("-1")]
    [InlineData("many")]
    public void FromEnvironment_rejects_out_of_range_or_non_integer_limit(string limit)
    {
        var env = new Dictionary<string, string?>
        {
            ["TRUSTED_PROXIES"] = "10.0.0.5",
            ["FORWARDED_HEADERS_LIMIT"] = limit,
        };

        Assert.Throws<InvalidOperationException>(() =>
            ForwardedHeadersConfig.FromEnvironment(name => env.GetValueOrDefault(name)));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(5)]
    [InlineData(-1)]
    public void ApplyTo_rejects_out_of_range_limit(int limit)
    {
        var config = new ForwardedHeadersConfig(
            new[] { IPAddress.Parse("10.0.0.5") },
            Array.Empty<System.Net.IPNetwork>(),
            limit);

        Assert.Throws<InvalidOperationException>(() => config.ApplyTo(new ForwardedHeadersOptions()));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(4)]
    public void ApplyTo_accepts_in_range_limit(int limit)
    {
        var config = new ForwardedHeadersConfig(
            new[] { IPAddress.Parse("10.0.0.5") },
            Array.Empty<System.Net.IPNetwork>(),
            limit);
        var options = new ForwardedHeadersOptions();

        config.ApplyTo(options);

        Assert.Equal(limit, options.ForwardLimit);
    }

    [Fact]
    public async Task Without_trusted_proxy_the_connection_ip_is_used()
    {
        var config = ForwardedHeadersConfig.FromEnvironment(name => name switch
        {
            "TRUST_PROXY" => "true",
            _ => null,
        });

        Assert.Null(config);
        var context = new DefaultHttpContext();
        context.Connection.RemoteIpAddress = IPAddress.Parse("203.0.113.9");
        context.Request.Headers["X-Forwarded-For"] = "1.1.1.1, 2.2.2.2";

        Assert.Equal("203.0.113.9", ForwardedHeadersConfig.ResolveClientIp(context));
    }

    [Fact]
    public void Configuration_clears_loopback_defaults_and_uses_configured_limit()
    {
        var options = new ForwardedHeadersOptions();
        Assert.NotEmpty(options.KnownProxies); // framework defaults include loopback
        Config(proxies: "10.0.0.5", limit: "2").ApplyTo(options);

        Assert.DoesNotContain(IPAddress.Loopback, options.KnownProxies);
        Assert.DoesNotContain(IPAddress.IPv6Loopback, options.KnownProxies);
        Assert.Contains(IPAddress.Parse("10.0.0.5"), options.KnownProxies);
        Assert.Equal(2, options.ForwardLimit);
        Assert.Equal(ForwardedHeaders.XForwardedFor, options.ForwardedHeaders);
    }

    [Fact]
    public void Invalid_trusted_proxy_configuration_fails_closed()
    {
        Assert.Throws<InvalidOperationException>(() =>
            ForwardedHeadersConfig.FromEnvironment(name => name == "TRUSTED_PROXIES" ? "not-an-ip" : null));
        Assert.Throws<InvalidOperationException>(() =>
            ForwardedHeadersConfig.FromEnvironment(name => name == "TRUSTED_PROXY_NETWORKS" ? "10.0.0.0/99" : null));
    }
}
