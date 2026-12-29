using FleetSec.Api.Secure;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace FleetSec.Api.Secure.Tests;

public class TransportLimitsTests
{
    [Fact]
    public void Kestrel_body_limit_is_8192_bytes_and_server_header_disabled()
    {
        var options = new KestrelServerOptions();

        ApiTransportLimits.Configure(options);

        Assert.Equal(8192, ApiTransportLimits.MaxRequestBodySize);
        Assert.Equal(8192, options.Limits.MaxRequestBodySize);
        Assert.False(options.AddServerHeader);
    }
}
