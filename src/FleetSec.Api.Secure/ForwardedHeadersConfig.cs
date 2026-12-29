using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.HttpOverrides;

namespace FleetSec.Api.Secure;

/// <summary>
/// Explicit client-IP forwarding configuration for ASP.NET Core's standard ForwardedHeaders
/// middleware. Forwarded headers are trusted only from the explicitly configured immediate
/// proxies or networks, and the number of processed entries is bounded to [1, 4] (default 1).
/// A FORWARDED_HEADERS_LIMIT outside that range is rejected with an error instead of being
/// clamped. When no trusted proxy is configured the middleware is not registered and
/// X-Forwarded-For is ignored completely.
/// </summary>
public sealed record ForwardedHeadersConfig(
    IReadOnlyList<IPAddress> KnownProxies,
    IReadOnlyList<System.Net.IPNetwork> KnownNetworks,
    int ForwardLimit)
{
    public const int DefaultForwardLimit = 1;
    public const int MaxForwardLimit = 4;

    public static ForwardedHeadersConfig? FromEnvironment(Func<string, string?>? getEnvironment = null)
    {
        var get = getEnvironment ?? Environment.GetEnvironmentVariable;
        var proxies = ParseProxies(get("TRUSTED_PROXIES"));
        var networks = ParseNetworks(get("TRUSTED_PROXY_NETWORKS"));
        if (proxies.Count == 0 && networks.Count == 0)
        {
            return null;
        }

        var limit = DefaultForwardLimit;
        var rawLimit = get("FORWARDED_HEADERS_LIMIT");
        if (!string.IsNullOrWhiteSpace(rawLimit))
        {
            if (!int.TryParse(rawLimit.Trim(), out limit) || limit < 1 || limit > MaxForwardLimit)
            {
                throw new InvalidOperationException("FORWARDED_HEADERS_LIMIT must be an integer between 1 and 4.");
            }
        }

        return new ForwardedHeadersConfig(proxies, networks, limit);
    }

    public void ApplyTo(ForwardedHeadersOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (ForwardLimit < 1 || ForwardLimit > MaxForwardLimit)
        {
            throw new InvalidOperationException("FORWARDED_HEADERS_LIMIT must be an integer between 1 and 4.");
        }
        // Clear the framework defaults (loopback proxies/networks): trust only explicit entries.
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor;
        options.KnownProxies.Clear();
        options.KnownIPNetworks.Clear();
        foreach (var proxy in KnownProxies)
        {
            options.KnownProxies.Add(proxy);
        }

        foreach (var network in KnownNetworks)
        {
            options.KnownIPNetworks.Add(network);
        }

        options.ForwardLimit = ForwardLimit;
    }

    /// <summary>
    /// Returns the client IP exactly as resolved by the standard middleware plus connection
    /// metadata. No forwarded header is ever parsed or trusted here.
    /// </summary>
    public static string ResolveClientIp(HttpContext context)
    {
        var address = context.Connection.RemoteIpAddress;
        if (address is null)
        {
            return "unknown";
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return address.ToString();
    }

    private static List<IPAddress> ParseProxies(string? value)
    {
        var list = new List<IPAddress>();
        foreach (var entry in Split(value))
        {
            if (!IPAddress.TryParse(entry, out var address))
            {
                throw new InvalidOperationException($"TRUSTED_PROXIES contains an invalid IP address: '{entry}'.");
            }

            if (!list.Contains(address))
            {
                list.Add(address);
            }
        }

        return list;
    }

    private static List<System.Net.IPNetwork> ParseNetworks(string? value)
    {
        var list = new List<System.Net.IPNetwork>();
        foreach (var entry in Split(value))
        {
            if (!System.Net.IPNetwork.TryParse(entry, out var network))
            {
                throw new InvalidOperationException($"TRUSTED_PROXY_NETWORKS contains an invalid CIDR: '{entry}'.");
            }

            if (!list.Contains(network))
            {
                list.Add(network);
            }
        }

        return list;
    }

    private static IEnumerable<string> Split(string? value) =>
        (value ?? string.Empty)
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Where(entry => entry.Length > 0);
}
