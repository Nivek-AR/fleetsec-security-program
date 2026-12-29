using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace FleetSec.Api.Secure;

/// <summary>
/// Transport-level request limits applied to the FleetSec.Api.Secure API host (Kestrel). The
/// 8192-byte body limit is Secure's own policy, aligned with the ALB WAF default 8 KB body
/// inspection limit (configurable by AWS up to 64 KB, not a fixed maximum). It does not rely on
/// the WAF alone to block larger request bodies; no endpoint widens it.
/// </summary>
internal static class ApiTransportLimits
{
    public const long MaxRequestBodySize = 8192;

    public static void Configure(KestrelServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.AddServerHeader = false;
        options.Limits.MaxRequestBodySize = MaxRequestBodySize;
    }
}
