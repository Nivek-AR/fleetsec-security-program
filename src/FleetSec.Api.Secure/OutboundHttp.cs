using System.Net;
using System.Net.Sockets;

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

    internal static IDiagnosticsTransport CreateDiagnosticsTransport(TimeSpan? timeout = null) =>
        new PinnedIpTransport(timeout);
}

/// <summary>
/// Production diagnostics transport. Each request gets a SocketsHttpHandler whose ConnectCallback
/// connects directly to the validated pinned IP:port; the request URI keeps the original hostname
/// so the Host header, TLS SNI and certificate validation still use it. No DNS lookup happens at
/// connect time.
/// </summary>
internal sealed class PinnedIpTransport : IDiagnosticsTransport
{
    private readonly TimeSpan _timeout;
    private readonly List<HttpClient> _clients = new();
    private bool _disposed;

    public PinnedIpTransport(TimeSpan? timeout = null)
    {
        _timeout = timeout ?? TimeSpan.FromSeconds(5);
    }

    public async Task<HttpResponseMessage> GetAsync(Uri uri, IPAddress pinnedAddress, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            UseProxy = false,
            ConnectCallback = (context, ct) => ConnectAsync(context, pinnedAddress, ct),
        };
        var client = new HttpClient(handler, disposeHandler: true) { Timeout = _timeout };
        _clients.Add(client);

        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        return await client.SendAsync(request, HttpCompletionOption.ResponseContentRead, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (var client in _clients)
        {
            client.Dispose();
        }

        _clients.Clear();
    }

    private static async ValueTask<Stream> ConnectAsync(
        SocketsHttpConnectionContext context,
        IPAddress pinnedAddress,
        CancellationToken cancellationToken)
    {
        var socket = new Socket(pinnedAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true,
        };

        try
        {
            await socket.ConnectAsync(new IPEndPoint(pinnedAddress, context.DnsEndPoint.Port), cancellationToken).ConfigureAwait(false);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
