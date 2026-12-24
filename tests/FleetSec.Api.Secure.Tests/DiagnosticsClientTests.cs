using System.Net;
using System.Text;
using FleetSec.Api.Secure;

namespace FleetSec.Api.Secure.Tests;

public class DiagnosticsClientTests
{
    private static readonly HashSet<string> Allowed = new(StringComparer.OrdinalIgnoreCase) { "diag-sim" };

    private sealed class StubHandler : HttpMessageHandler
    {
        private readonly Func<HttpRequestMessage, HttpResponseMessage> _responder;

        public StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) => _responder = responder;

        public List<string> Requested { get; } = new();

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requested.Add(request.RequestUri!.ToString());
            return Task.FromResult(_responder(request));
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

    private static HttpClient Client(StubHandler handler) => new(handler, disposeHandler: true);

    private static string QueryValue(string query, string name)
    {
        var marker = "?" + name + "=";
        return query.StartsWith(marker, StringComparison.Ordinal) ? query[marker.Length..] : "/status";
    }

    [Theory]
    [InlineData("http://diag-sim:8080/redirect?to=http://metadata-sim:8082/latest/meta-data/iam/security-credentials/fleetsec-lab-role")]
    [InlineData("http://diag-sim:8080/redirect?to=http://127.0.0.1:8080/api/v1/health")]
    [InlineData("http://diag-sim:8080/redirect?to=http://10.0.0.5/x")]
    [InlineData("http://diag-sim:8080/redirect?to=http://169.254.169.254/latest/meta-data/")]
    [InlineData("http://diag-sim:8080/redirect?to=http://evil.example/x")]
    public async Task Redirect_to_a_disallowed_destination_is_rejected_without_following(string url)
    {
        var handler = new StubHandler(request => StubHandler.Redirect(QueryValue(request.RequestUri!.Query, "to")));
        var result = await DiagnosticsClient.FetchAsync(url, Allowed, Client(handler));

        Assert.Equal(FetchOutcome.UrlNotAllowed, result.Outcome);
        Assert.Equal("", result.Body);
        // Only the allowlisted first hop was ever requested.
        Assert.Single(handler.Requested);
        Assert.StartsWith("http://diag-sim:8080/", handler.Requested[0]);
    }

    [Fact]
    public async Task Redirect_to_an_allowed_destination_is_followed_and_validated_again()
    {
        var handler = new StubHandler(request => request.RequestUri!.AbsolutePath == "/redirect"
            ? StubHandler.Redirect("/status")
            : StubHandler.Json(HttpStatusCode.OK, "{\"status\":\"ok\"}"));
        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/redirect?to=/status", Allowed, Client(handler));

        Assert.Equal(FetchOutcome.Ok, result.Outcome);
        Assert.Equal(200, result.Status);
        Assert.Contains("ok", result.Body);
        Assert.Equal(new[] { "http://diag-sim:8080/redirect?to=/status", "http://diag-sim:8080/status" }, handler.Requested);
    }

    [Fact]
    public async Task Redirect_chains_longer_than_the_limit_are_rejected()
    {
        var handler = new StubHandler(_ => StubHandler.Redirect("/redirect"));
        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/redirect", Allowed, Client(handler));

        Assert.Equal(FetchOutcome.UrlNotAllowed, result.Outcome);
        Assert.True(handler.Requested.Count <= 3);
    }

    [Fact]
    public async Task Upstream_errors_never_expose_internal_exception_text()
    {
        var handler = new StubHandler(_ => throw new HttpRequestException("connection to secret-internal-host:8080 refused"));
        var result = await DiagnosticsClient.FetchAsync("http://diag-sim:8080/status", Allowed, Client(handler));

        Assert.Equal(FetchOutcome.UpstreamUnavailable, result.Outcome);
        Assert.Equal("", result.Body);
        Assert.DoesNotContain("secret-internal-host", result.ToString());
    }

    [Theory]
    [InlineData("file:///etc/passwd")]
    [InlineData("gopher://diag-sim:8080/_x")]
    [InlineData("http://diag-sim@evil.example/x")]
    [InlineData("http://diag-sim.evil.example/x")]
    [InlineData("http://localhost:8080/status")]
    [InlineData("http://127.0.0.1:8080/status")]
    [InlineData("http://[::1]:8080/status")]
    [InlineData("http://10.0.0.5/status")]
    [InlineData("http://diag-sim:8080/status")]
    public void Target_validation_rejects_non_allowlisted_or_local_destinations(string candidate)
    {
        var expected = candidate == "http://diag-sim:8080/status";
        Assert.Equal(expected, DiagnosticsClient.IsAllowedTarget(candidate, Allowed, out _));
    }
}
