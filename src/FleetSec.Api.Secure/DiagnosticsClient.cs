using System.Net;
using System.Net.Sockets;

namespace FleetSec.Api.Secure;

public enum FetchOutcome
{
    Ok,
    UrlNotAllowed,
    UpstreamUnavailable,
}

public sealed record FetchResult(FetchOutcome Outcome, string Url, int Status, string Body);

/// <summary>Resolves every address (A and AAAA) for a host before a hop is allowed.</summary>
public delegate Task<IReadOnlyList<IPAddress>> DiagnosticsDnsResolver(string host, CancellationToken cancellationToken);

/// <summary>
/// Sends one diagnostics GET to an already validated, pinned destination address. Implementations
/// must connect to <paramref name="pinnedAddress"/> and must not resolve the URI host again.
/// </summary>
public interface IDiagnosticsTransport : IDisposable
{
    Task<HttpResponseMessage> GetAsync(Uri uri, IPAddress pinnedAddress, CancellationToken cancellationToken);
}

/// <summary>
/// V-03 remediation: outbound diagnostics fetch that validates every hop, scheme, allowlist entry
/// and all DNS answers before connecting, then pins the chosen address for the connection. The HTTP
/// handler never follows redirects on its own; each Location is resolved against the current URL
/// and re-validated (including DNS) against the same allowlist. No exception text is surfaced.
/// </summary>
public static class DiagnosticsClient
{
    private const int MaxRedirects = 2;

    public static HttpClient CreateClient() => OutboundHttp.CreateClient();

    public static bool IsAllowedTarget(string? raw, IReadOnlySet<string> allowedHosts, out Uri? uri)
    {
        uri = null;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        if (!Uri.TryCreate(raw, UriKind.Absolute, out var candidate))
        {
            return false;
        }

        if (!string.Equals(candidate.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(candidate.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var host = candidate.Host;
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        var normalizedHost = host.TrimEnd('.');
        if (string.Equals(normalizedHost, "localhost", StringComparison.OrdinalIgnoreCase) ||
            normalizedHost.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (candidate.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
        {
            return false;
        }

        if (IPAddress.TryParse(host.Trim('[', ']'), out _))
        {
            return false;
        }

        if (!allowedHosts.Contains(normalizedHost))
        {
            return false;
        }

        uri = candidate;
        return true;
    }

    public static Task<FetchResult> FetchAsync(
        string url,
        IReadOnlySet<string> allowedHosts,
        CancellationToken cancellationToken = default) =>
        FetchAsync(url, allowedHosts, transport: null, resolver: null, cancellationToken);

    internal static async Task<FetchResult> FetchAsync(
        string url,
        IReadOnlySet<string> allowedHosts,
        IDiagnosticsTransport? transport,
        DiagnosticsDnsResolver? resolver,
        CancellationToken cancellationToken = default)
    {
        var ownsTransport = transport is null;
        var activeTransport = transport ?? OutboundHttp.CreateDiagnosticsTransport();
        var activeResolver = resolver ?? ResolveHostAsync;
        try
        {
            var current = url;
            var firstHop = await TryValidateHopAsync(current, allowedHosts, activeResolver, cancellationToken).ConfigureAwait(false);
            var uri = firstHop.Uri;
            var pinnedAddress = firstHop.PinnedAddress;
            if (!firstHop.Allowed || uri is null || pinnedAddress is null)
            {
                return new FetchResult(FetchOutcome.UrlNotAllowed, url, 0, string.Empty);
            }

            for (var hop = 0; hop <= MaxRedirects; hop++)
            {
                using var response = await activeTransport.GetAsync(uri, pinnedAddress, cancellationToken).ConfigureAwait(false);
                var status = (int)response.StatusCode;

                if (status is 301 or 302 or 303 or 307 or 308)
                {
                    var location = response.Headers.Location;
                    if (location is null)
                    {
                        return new FetchResult(FetchOutcome.UrlNotAllowed, current, status, string.Empty);
                    }

                    var next = location.IsAbsoluteUri ? location.ToString() : new Uri(uri, location).ToString();
                    if (hop == MaxRedirects)
                    {
                        return new FetchResult(FetchOutcome.UrlNotAllowed, next, status, string.Empty);
                    }

                    var nextHop = await TryValidateHopAsync(next, allowedHosts, activeResolver, cancellationToken).ConfigureAwait(false);
                    var nextUri = nextHop.Uri;
                    var nextPinnedAddress = nextHop.PinnedAddress;
                    if (!nextHop.Allowed || nextUri is null || nextPinnedAddress is null)
                    {
                        return new FetchResult(FetchOutcome.UrlNotAllowed, next, status, string.Empty);
                    }

                    current = next;
                    uri = nextUri;
                    pinnedAddress = nextPinnedAddress;
                    continue;
                }

                var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
                return new FetchResult(FetchOutcome.Ok, current, status, body);
            }

            return new FetchResult(FetchOutcome.UrlNotAllowed, url, 0, string.Empty);
        }
        catch (Exception)
        {
            // Never return internal exception details (messages, stack, host names) to the client.
            return new FetchResult(FetchOutcome.UpstreamUnavailable, url, 0, string.Empty);
        }
        finally
        {
            if (ownsTransport)
            {
                activeTransport.Dispose();
            }
        }
    }

    private static async Task<(bool Allowed, Uri? Uri, IPAddress? PinnedAddress)> TryValidateHopAsync(
        string raw,
        IReadOnlySet<string> allowedHosts,
        DiagnosticsDnsResolver resolver,
        CancellationToken cancellationToken)
    {
        if (!IsAllowedTarget(raw, allowedHosts, out var uri) || uri is null)
        {
            return (false, null, null);
        }

        var host = uri.Host.TrimEnd('.');
        var addresses = await resolver(host, cancellationToken).ConfigureAwait(false);
        if (addresses is null || addresses.Count == 0)
        {
            return (false, null, null);
        }

        foreach (var address in addresses)
        {
            if (address is null || IsBlockedAddress(address))
            {
                return (false, null, null);
            }
        }

        return (true, uri, NormalizeAddress(addresses[0]));
    }

    private static async Task<IReadOnlyList<IPAddress>> ResolveHostAsync(string host, CancellationToken cancellationToken)
    {
        var addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        return addresses;
    }

    internal static bool IsBlockedAddress(IPAddress address)
    {
        var normalized = NormalizeAddress(address);
        if (normalized.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> octets = stackalloc byte[4];
            normalized.TryWriteBytes(octets, out _);
            return octets[0] == 0
                || octets[0] == 10
                || octets[0] == 127
                || (octets[0] == 100 && octets[1] is >= 64 and <= 127)
                || (octets[0] == 169 && octets[1] == 254)
                || (octets[0] == 172 && octets[1] is >= 16 and <= 31)
                || (octets[0] == 192 && octets[1] == 168)
                || octets[0] >= 224;
        }

        if (normalized.AddressFamily == AddressFamily.InterNetworkV6)
        {
            Span<byte> bytes = stackalloc byte[16];
            normalized.TryWriteBytes(bytes, out _);
            return bytes[0] == 0xFF
                || (bytes[0] & 0xFE) == 0xFC
                || (bytes[0] == 0xFE && (bytes[1] & 0xC0) == 0x80);
        }

        // Unknown address families are rejected conservatively.
        return true;
    }

    /// <summary>
    /// Folds IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d) IPv6 forms down to
    /// IPv4 so they are checked against the IPv4 blocked ranges and cannot bypass validation.
    /// </summary>
    private static IPAddress NormalizeAddress(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        var bytes = address.GetAddressBytes();
        for (var i = 0; i < 12; i++)
        {
            if (bytes[i] != 0)
            {
                return address;
            }
        }

        return new IPAddress(new byte[] { bytes[12], bytes[13], bytes[14], bytes[15] });
    }
}
