namespace FleetSec.Api.Secure;

/// <summary>
/// Shared outbound HTTP client factory for Secure: redirects are never followed automatically
/// (every hop is validated by the caller) and cookies are not kept. Used by the diagnostics fetch
/// and by the FleetPay call.
/// </summary>
public static class OutboundHttp
{
    public static HttpClient CreateClient(TimeSpan? timeout = null) =>
        new(new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false }, disposeHandler: true)
        {
            Timeout = timeout ?? TimeSpan.FromSeconds(5),
        };
}
