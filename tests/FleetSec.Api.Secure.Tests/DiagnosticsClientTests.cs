using System.Net;
using System.Net.Sockets;
using System.Text;
using FleetSec.Api.Secure;

namespace FleetSec.Api.Secure.Tests;

public class DiagnosticsClientTests
{
    private static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase) { "diag-sim" };
    private static readonly IPAddress PublicIpv4 = IPAddress.Parse("203.0.113.10");
    private static readonly IPAddress PublicIpv4Alt = IPAddress.Parse("203.0.113.20");
    private static readonly IPAddress PublicIpv6 = IPAddress.Parse("2001:db8::10");
    private static readonly IPAddress PrivateIpv4 = IPAddress.Parse("10.0.0.5");

    private sealed class StubTransport : IDiagnosticsTransport
    {
        private readonly Func<Uri, IPAddress, HttpResponseMessage> _responder;

        public StubTransport(Func<Uri, IPAddress, HttpResponseMessage> responder) => _responder = responder;

        public List<(Uri Uri, IPAddress PinnedAddress)> Requests { get; } = new();

        public Task<HttpResponseMessage> GetAsync(Uri uri, IPAddress pinnedAddress, CancellationToken cancellationToken)
        {
            Requests.Add((uri, pinnedAddress));
            return Task.FromResult(_responder(uri, pinnedAddress));
        }

        public void Dispose()
        {
        }

        public static HttpResponseMessage Redirect(string location)
        {
            var response = new HttpResponseMessage(HttpStatusCode.Found);
            response.Headers.Location = new Uri(location, UriKind.RelativeOrAbsolute);
            return response;
        }

        public static HttpResponseMessage Json(HttpStatusCode status, string body) =>
            new(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
    }

    private static DiagnosticsDnsResolver Resolver(params IPAddress[] addresses) =>
        (_, _) => Task.FromResult<IReadOnlyList<IPAddress>>(addresses);

    private static DiagnosticsDnsResolver SequentialResolver(List<string> calls, params IPAddress[][] responses)
    {
        var index = 0;
        return (host, _) =>
        {
            calls.Add(host);
            var addresses = responses[Math.Min(index, responses.Length - 1)];
            index++;
            return Task.FromResult<IReadOnlyList<IPAddress>>(addresses);
        };
    }

    private static string QueryValue(string query, string name)
    {
        var marker = "?" + name + "=";
        return query.StartsWith(marker, StringComparison.Ordinal) ? query[marker.Length..] : "/status";
    }

    public static TheoryData<string> BlockedAddresses => new()
    {
        "127.0.0.1",
        "127.255.255.254",
        "::1",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.169.254",
        "169.254.0.1",
        "fe80::1",
        "fe80::abcd",
        "100.64.0.1",
        "100.127.255.254",
        "224.0.0.1",
        "239.255.255.255",
        "ff02::1",
        "0.0.0.0",
        "0.1.2.3",
        "::",
        "fc00::1",
        "fd00::1",
        "fd00:ec2::254",
        "240.0.0.1",
        "255.255.255.255",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:192.168.1.1",
        "::ffff:100.64.0.1",
        "::ffff:224.0.0.1",
        "::ffff:0.0.0.0",
        "::ffff:255.255.255.255",
        "::127.0.0.1",
        "::169.254.169.254",
    };

    public static TheoryData<string> AllowedAddresses => new()
    {
        "203.0.113.10",
        "203.0.113.254",
        "198.51.100.20",
        "8.8.8.8",
        "172.15.255.255",
        "172.32.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "169.253.255.255",
        "169.255.0.1",
        "192.169.0.1",
        "11.0.0.1",
        "2001:db8::10",
        "2606:4700:4700::1111",
        "::ffff:203.0.113.10",
        "::203.0.113.10",
    };

    public static TheoryData<string, string> MixedResolutions => new()
    {
        { "203.0.113.10", "10.0.0.5" },
        { "2001:db8::10", "::1" },
        { "203.0.113.10", "::ffff:169.254.169.254" },
    };

    [Fact]
    public async Task Dns_rebinding_between_validation_and_connect_never_reaches_private_ip()
    {
        var dnsCalls = 0;
        DiagnosticsDnsResolver resolver = (_, _) =>
        {
            dnsCalls++;
            IReadOnlyList<IPAddress> addresses = dnsCalls == 1
                ? new[] { PublicIpv4 }
                : new[] { PrivateIpv4 };
            return Task.FromResult(addresses);
        };
        var transport = new StubTransport((_, _) => StubTransport.Json(HttpStatusCode.OK, "{\"status\":\"ok\"}"));

        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/status", Allowed, transport, resolver);

        Assert.Equal(FetchOutcome.Ok, result.Outcome);
        Assert.Equal(1, dnsCalls);
        var request = Assert.Single(transport.Requests);
        Assert.Equal(PublicIpv4, request.PinnedAddress);
        Assert.Equal("diag-sim", request.Uri.Host);
        Assert.DoesNotContain(transport.Requests, r => r.PinnedAddress.Equals(PrivateIpv4));
    }

    [Fact]
    public async Task Pinned_address_is_passed_to_transport_and_original_uri_host_is_preserved()
    {
        var transport = new StubTransport((_, _) => StubTransport.Json(HttpStatusCode.OK, "{\"status\":\"ok\"}"));

        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/status", Allowed, transport, Resolver(PublicIpv6));

        Assert.Equal(FetchOutcome.Ok, result.Outcome);
        var request = Assert.Single(transport.Requests);
        Assert.Equal(PublicIpv6, request.PinnedAddress);
        Assert.Equal("diag-sim", request.Uri.Host);
        Assert.Equal(8080, request.Uri.Port);
    }

    [Theory]
    [MemberData(nameof(BlockedAddresses))]
    public async Task Blocked_address_forms_are_rejected_by_validation(string address)
    {
        var blocked = IPAddress.Parse(address);
        Assert.True(DiagnosticsClient.IsBlockedAddress(blocked), $"{address} should be blocked");

        var transport = new StubTransport((_, _) => StubTransport.Json(HttpStatusCode.OK, "{}"));
        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/status", Allowed, transport, Resolver(blocked));

        Assert.Equal(FetchOutcome.UrlNotAllowed, result.Outcome);
        Assert.Equal(string.Empty, result.Body);
        Assert.Empty(transport.Requests);
    }

    [Theory]
    [MemberData(nameof(AllowedAddresses))]
    public async Task Public_addresses_are_allowed_and_pinned(string address)
    {
        var allowedAddress = IPAddress.Parse(address);
        Assert.False(DiagnosticsClient.IsBlockedAddress(allowedAddress), $"{address} should not be blocked");

        var transport = new StubTransport((_, _) => StubTransport.Json(HttpStatusCode.OK, "{\"status\":\"ok\"}"));
        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/status", Allowed, transport, Resolver(allowedAddress));

        Assert.Equal(FetchOutcome.Ok, result.Outcome);
        var request = Assert.Single(transport.Requests);
        Assert.False(DiagnosticsClient.IsBlockedAddress(request.PinnedAddress));
        Assert.DoesNotContain(request.PinnedAddress, new[] { IPAddress.IPv6Loopback, IPAddress.Loopback });
    }

    [Fact]
    public async Task Every_resolved_A_and_AAAA_record_is_validated()
    {
        var transport = new StubTransport((_, _) => StubTransport.Json(HttpStatusCode.OK, "{}"));

        var mixedV4 = await DiagnosticsClient.FetchAsync(
            "http://diag-sim:8080/status", Allowed, transport, Resolver(PublicIpv4, PrivateIpv4));
        var mixedV6 = await DiagnosticsClient.FetchAsync(
            "http://diag-sim:8080/status", Allowed, transport, Resolver(PublicIpv6, IPAddress.IPv6Loopback));
        var mixedMapped = await DiagnosticsClient.FetchAsync(
            "http://diag-sim:8080/status", Allowed, transport, Resolver(PublicIpv4, IPAddress.Parse("::ffff:169.254.169.254")));
        var noAddresses = await DiagnosticsClient.FetchAsync(
            "http://diag-sim:8080/status", Allowed, transport, Resolver());

        Assert.Equal(FetchOutcome.UrlNotAllowed, mixedV4.Outcome);
        Assert.Equal(FetchOutcome.UrlNotAllowed, mixedV6.Outcome);
        Assert.Equal(FetchOutcome.UrlNotAllowed, mixedMapped.Outcome);
        Assert.Equal(FetchOutcome.UrlNotAllowed, noAddresses.Outcome);
        Assert.Empty(transport.Requests);
    }

    [Theory]
    [MemberData(nameof(MixedResolutions))]
    public async Task Mixed_public_and_private_dns_answers_are_rejected(string first, string second)
    {
        var transport = new StubTransport((_, _) => StubTransport.Json(HttpStatusCode.OK, "{}"));

        var result = await DiagnosticsClient.FetchAsync(
            "http://diag-sim:8080/status",
            Allowed,
            transport,
            Resolver(IPAddress.Parse(first), IPAddress.Parse(second)));

        Assert.Equal(FetchOutcome.UrlNotAllowed, result.Outcome);
        Assert.Empty(transport.Requests);
    }

    [Theory]
    [InlineData("http://diag-sim:8080/redirect?to=http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role")]
    [InlineData("http://diag-sim:8080/redirect?to=http://127.0.0.1:8080/api/v1/health")]
    [InlineData("http://diag-sim:8080/redirect?to=http://10.0.0.5/x")]
    [InlineData("http://diag-sim:8080/redirect?to=http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://diag-sim:8080/redirect?to=http://evil.example/x")]
    public async Task Redirect_to_a_disallowed_destination_is_rejected_without_following(string url)
    {
        var transport = new StubTransport((uri, _) => StubTransport.Redirect(QueryValue(uri.Query, "to")));

        var result = await DiagnosticsClient.FetchAsync(url, Allowed, transport, Resolver(PublicIpv4));

        Assert.Equal(FetchOutcome.UrlNotAllowed, result.Outcome);
        Assert.Equal("", result.Body);
        // Only the allowlisted first hop was ever requested.
        var request = Assert.Single(transport.Requests);
        Assert.StartsWith("http://diag-sim:8080/", request.Uri.ToString());
        Assert.Equal(PublicIpv4, request.PinnedAddress);
    }

    [Fact]
    public async Task Redirect_to_allowed_host_is_revalidated_and_blocked_when_it_resolves_privately()
    {
        var calls = new List<string>();
        var resolver = SequentialResolver(calls, new[] { PublicIpv4 }, new[] { PrivateIpv4 });
        var transport = new StubTransport((uri, _) => uri.AbsolutePath == "/redirect"
            ? StubTransport.Redirect("/status")
            : StubTransport.Json(HttpStatusCode.OK, "{}"));

        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/redirect", Allowed, transport, resolver);

        Assert.Equal(FetchOutcome.UrlNotAllowed, result.Outcome);
        var request = Assert.Single(transport.Requests);
        Assert.Equal("/redirect", request.Uri.AbsolutePath);
        Assert.True(calls.Count == 2);
        Assert.All(calls, host => Assert.Equal("diag-sim", host));
    }

    [Fact]
    public async Task Redirect_to_an_allowed_destination_is_followed_and_revalidated_per_hop()
    {
        var calls = new List<string>();
        var resolver = SequentialResolver(calls, new[] { PublicIpv4 }, new[] { PublicIpv4Alt });
        var transport = new StubTransport((uri, _) => uri.AbsolutePath == "/redirect"
            ? StubTransport.Redirect("/status")
            : StubTransport.Json(HttpStatusCode.OK, "{\"status\":\"ok\"}"));

        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/redirect?to=/status", Allowed, transport, resolver);

        Assert.Equal(FetchOutcome.Ok, result.Outcome);
        Assert.Equal(200, result.Status);
        Assert.Contains("ok", result.Body);
        Assert.Equal(new[] { "/redirect", "/status" }, transport.Requests.Select(r => r.Uri.AbsolutePath));
        Assert.Equal(new[] { PublicIpv4, PublicIpv4Alt }, transport.Requests.Select(r => r.PinnedAddress));
        Assert.Equal(new[] { "diag-sim", "diag-sim" }, calls);
    }

    [Fact]
    public async Task Redirect_chains_longer_than_the_limit_are_rejected()
    {
        var transport = new StubTransport((_, _) => StubTransport.Redirect("/redirect"));
        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/redirect", Allowed, transport, Resolver(PublicIpv4));

        Assert.Equal(FetchOutcome.UrlNotAllowed, result.Outcome);
        Assert.True(transport.Requests.Count == 3);
    }

    [Fact]
    public async Task Upstream_errors_never_expose_internal_exception_text()
    {
        var transport = new StubTransport((_, _) => throw new HttpRequestException("connection to secret-internal-host:8080 refused"));
        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/status", Allowed, transport, Resolver(PublicIpv4));

        Assert.Equal(FetchOutcome.UpstreamUnavailable, result.Outcome);
        Assert.Equal("", result.Body);
        Assert.DoesNotContain("secret-internal-host", result.ToString());
    }

    [Fact]
    public async Task Dns_failures_never_expose_internal_exception_text()
    {
        DiagnosticsDnsResolver resolver = (_, _) => throw new InvalidOperationException("dns secret failure");
        var transport = new StubTransport((_, _) => StubTransport.Json(HttpStatusCode.OK, "{}"));

        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/status", Allowed, transport, resolver);

        Assert.Equal(FetchOutcome.UpstreamUnavailable, result.Outcome);
        Assert.Equal("", result.Body);
        Assert.DoesNotContain("dns secret failure", result.ToString());
        Assert.Empty(transport.Requests);
    }

    [Fact]
    public async Task Production_transport_connects_to_pinned_loopback_ip_while_preserving_host_header_and_uri_host()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            const string host = "pinned-only.invalid";
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

            var serverTask = Task.Run(async () =>
            {
                using var socket = await listener.AcceptSocketAsync(cts.Token);
                await using var stream = new NetworkStream(socket, ownsSocket: false);
                var buffer = new byte[4096];
                var received = new StringBuilder();
                while (!received.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                {
                    var read = await stream.ReadAsync(buffer, cts.Token);
                    if (read == 0)
                    {
                        break;
                    }

                    received.Append(Encoding.ASCII.GetString(buffer, 0, read));
                }

                var requestText = received.ToString();
                var responseBytes = Encoding.ASCII.GetBytes(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
                await stream.WriteAsync(responseBytes, cts.Token);
                await stream.FlushAsync(cts.Token);
                return requestText;
            }, cts.Token);

            using var transport = OutboundHttp.CreateDiagnosticsTransport();
            using var response = await transport.GetAsync(new Uri($"http://{host}:{port}/status"), IPAddress.Loopback, cts.Token);
            var requestText = await serverTask;

            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Equal("ok", await response.Content.ReadAsStringAsync(cts.Token));
            Assert.Contains("GET /status HTTP/1.1", requestText, StringComparison.Ordinal);
            Assert.Contains($"Host: {host}:{port}", requestText, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            listener.Stop();
        }
    }

    [Theory]
    [InlineData("file:///etc/passwd")]
    [InlineData("gopher://diag-sim:8080/_x")]
    [InlineData("http://diag-sim@evil.example/x")]
    [InlineData("http://diag-sim.evil.example/x")]
    [InlineData("http://localhost:8080/status")]
    [InlineData("http://sub.localhost:8080/status")]
    [InlineData("http://127.0.0.1:8080/status")]
    [InlineData("http://[::1]:8080/status")]
    [InlineData("http://10.0.0.5/status")]
    [InlineData("http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://100.64.0.1/status")]
    [InlineData("http://224.0.0.1/status")]
    [InlineData("http://0.0.0.0/status")]
    [InlineData("http://[::ffff:127.0.0.1]:8080/status")]
    [InlineData("http://[fd00:ec2::254]/latest/meta-data/")]
    [InlineData("http://diag-sim:8080/status")]
    public void Target_validation_rejects_non_allowlisted_or_local_destinations(string candidate)
    {
        var expected = candidate == "http://diag-sim:8080/status";
        Assert.Equal(expected, DiagnosticsClient.IsAllowedTarget(candidate, Allowed, out _));
    }
}
