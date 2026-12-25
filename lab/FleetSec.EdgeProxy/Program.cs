using System.Net;
using System.Net.Sockets;

// Fixed-map TCP forwarder for the lab's host-published loopback ports.
// Each published host port maps to exactly one upstream address in an internal zone; no
// forwarding destination is derived from client input. Application containers live only on
// internal networks and have no route to the host, so only this edge tier is reachable from
// the host (and only through the fixed mappings below).

var spec = Environment.GetEnvironmentVariable("EDGE_PROXY_MAP");
if (string.IsNullOrWhiteSpace(spec))
{
    Console.Error.WriteLine("FATAL: EDGE_PROXY_MAP is empty.");
    return 1;
}

var mappings = new List<Mapping>();
foreach (var entry in spec.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
{
    var equals = entry.IndexOf('=');
    if (equals <= 0 || equals == entry.Length - 1)
    {
        Console.Error.WriteLine("FATAL: EDGE_PROXY_MAP entries must be listenPort=upstreamIp:port.");
        return 1;
    }

    var listenText = entry[..equals].Trim();
    var upstreamText = entry[(equals + 1)..].Trim();
    var separator = upstreamText.LastIndexOf(':');
    if (!int.TryParse(listenText, out var listenPort) || listenPort is < 1 or > 65535
        || separator <= 0 || separator == upstreamText.Length - 1
        || !IPAddress.TryParse(upstreamText[..separator], out var upstreamAddress)
        || !int.TryParse(upstreamText[(separator + 1)..], out var upstreamPort)
        || upstreamPort is < 1 or > 65535)
    {
        Console.Error.WriteLine("FATAL: invalid EDGE_PROXY_MAP entry.");
        return 1;
    }

    mappings.Add(new Mapping(listenPort, new IPEndPoint(upstreamAddress, upstreamPort)));
}

using var shutdown = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    shutdown.Cancel();
};
AppDomain.CurrentDomain.ProcessExit += (_, _) => shutdown.Cancel();

var listeners = mappings.Select(mapping => RunListenerAsync(mapping, shutdown.Token)).ToArray();
await Task.WhenAll(listeners);
return 0;

static async Task RunListenerAsync(Mapping mapping, CancellationToken cancellationToken)
{
    var listener = new TcpListener(IPAddress.Any, mapping.ListenPort);
    listener.Start(256);
    using var registration = cancellationToken.Register(listener.Stop);

    Console.WriteLine($"edge-proxy listening port={mapping.ListenPort} upstream=internal-zone");
    try
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(cancellationToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }

            _ = ForwardAsync(client, mapping.Upstream, cancellationToken);
        }
    }
    finally
    {
        listener.Stop();
    }
}

static async Task ForwardAsync(TcpClient client, IPEndPoint upstreamEndPoint, CancellationToken cancellationToken)
{
    using (client)
    using (var upstream = new TcpClient(upstreamEndPoint.AddressFamily))
    {
        client.NoDelay = true;
        upstream.NoDelay = true;
        try
        {
            await upstream.ConnectAsync(upstreamEndPoint, cancellationToken);
            using var clientStream = client.GetStream();
            using var upstreamStream = upstream.GetStream();
            var clientToUpstream = clientStream.CopyToAsync(upstreamStream, cancellationToken);
            var upstreamToClient = upstreamStream.CopyToAsync(clientStream, cancellationToken);
            await Task.WhenAny(clientToUpstream, upstreamToClient);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
            // Client/upstream closed or broker restarted; per-connection failure only.
        }
    }
}

internal sealed record Mapping(int ListenPort, IPEndPoint Upstream);
