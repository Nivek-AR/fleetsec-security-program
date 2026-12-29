using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace FleetSec.Api.Secure;

/// <summary>
/// Transport-level request limits applied to the whole API host (Kestrel). The 8192-byte body
/// limit matches the ALB WAF 8 KB body inspection limit; no endpoint widens it.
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
