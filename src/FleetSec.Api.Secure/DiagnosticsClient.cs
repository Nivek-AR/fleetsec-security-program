using System.Net;

namespace FleetSec.Api.Secure;

public enum FetchOutcome
{
    Ok,
    UrlNotAllowed,
    UpstreamUnavailable,
}

public sealed record FetchResult(FetchOutcome Outcome, string Url, int Status, string Body);

/// <summary>
/// V-03 remediation: outbound diagnostics fetch that validates the destination on every hop.
/// The HTTP handler never follows redirects on its own; each Location is resolved against the
/// current URL and re-validated against the same allowlist. No exception text is surfaced.
/// </summary>
public static class DiagnosticsClient
{
    private const int MaxRedirects = 2;

    public static HttpClient CreateClient() =>
        new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false }, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(5),
        };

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

    public static async Task<FetchResult> FetchAsync(
        string url,
        IReadOnlySet<string> allowedHosts,
        HttpClient? client = null,
        CancellationToken cancellationToken = default)
    {
        var ownsClient = client is null;
        var http = client ?? CreateClient();
        try
        {
            var current = url;
            for (var hop = 0; hop <= MaxRedirects; hop++)
            {
                if (!IsAllowedTarget(current, allowedHosts, out var uri) || uri is null)
                {
                    return new FetchResult(FetchOutcome.UrlNotAllowed, url, 0, string.Empty);
                }

                using var response = await http.GetAsync(uri, HttpCompletionOption.ResponseContentRead, cancellationToken);
                var status = (int)response.StatusCode;

                if (status is 301 or 302 or 303 or 307 or 308)
                {
                    var location = response.Headers.Location;
                    if (location is null)
                    {
                        return new FetchResult(FetchOutcome.UrlNotAllowed, current, status, string.Empty);
                    }

                    var next = location.IsAbsoluteUri ? location.ToString() : new Uri(uri, location).ToString();
                    if (hop == MaxRedirects || !IsAllowedTarget(next, allowedHosts, out _))
                    {
                        return new FetchResult(FetchOutcome.UrlNotAllowed, next, status, string.Empty);
                    }

                    current = next;
                    continue;
                }

                var body = await response.Content.ReadAsStringAsync(cancellationToken);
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
            if (ownsClient)
            {
                http.Dispose();
            }
        }
    }
}
