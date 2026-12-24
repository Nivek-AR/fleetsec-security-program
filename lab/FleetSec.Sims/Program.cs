// FleetSec.Sims — simulated internal services of one lab zone:
//   8080 diag-sim      allowed diagnostics endpoint (Secure allowlists host diag-sim in its zone)
//   8081 fleetpay-sim  internal payout service protected by X-Api-Key (+ /internal/config)
//   8082 metadata-sim  stand-in for the AWS instance metadata service (169.254.169.254 in AWS)
// Every value is fictitious and only valid inside its lab zone.

using System.Text.RegularExpressions;
using FleetSec.Lab.Protocol;

var builder = WebApplication.CreateBuilder(args);

builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(options => options.SingleLine = true);

var urls = Environment.GetEnvironmentVariable("SIMS_URLS")
           ?? "http://0.0.0.0:8080;http://0.0.0.0:8081;http://0.0.0.0:8082";
builder.WebHost.UseUrls(urls.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));

string fleetPayApiKey;
try
{
    fleetPayApiKey = LoadSecret("FLEETPAY_API_KEY");
}
catch (Exception ex) when (ex is InvalidOperationException or IOException)
{
    Console.Error.WriteLine($"FATAL: FleetPay API key unavailable: {ex.Message}");
    return 1;
}

if (string.IsNullOrWhiteSpace(fleetPayApiKey))
{
    Console.Error.WriteLine("FATAL: FleetPay API key not configured for this zone");
    return 1;
}

var app = builder.Build();

app.Run(async ctx =>
{
    var port = ctx.Connection.LocalPort;
    var path = ctx.Request.Path.Value ?? "/";

    switch (port)
    {
        case 8080 when HttpMethods.IsGet(ctx.Request.Method) && path == "/status":
            await ctx.Response.WriteAsJsonAsync(new { status = "ok", node = "diag-sim-1" });
            return;

        case 8080 when HttpMethods.IsGet(ctx.Request.Method) && path == "/redirect":
            // Redirector on an allowlisted host: used to prove that Secure validates every hop.
            var target = ctx.Request.Query["to"].ToString();
            ctx.Response.StatusCode = StatusCodes.Status302Found;
            ctx.Response.Headers.Location = target;
            return;

        case 8081 when HttpMethods.IsGet(ctx.Request.Method) && path == "/v1/payouts/summary":
            var provided = ctx.Request.Headers["X-Api-Key"].ToString();
            if (fleetPayApiKey.Length == 0 || provided != fleetPayApiKey)
            {
                ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
                await ctx.Response.WriteAsJsonAsync(new { error = "invalid_api_key" });
                return;
            }

            await ctx.Response.WriteAsJsonAsync(new
            {
                period = "2026-12",
                payout_total_cop = 123456789,
                currency = "COP",
                source = "fleetpay-sim",
            });
            return;

        case 8081 when HttpMethods.IsGet(ctx.Request.Method) && path == "/internal/config":
            // Internal endpoint: reachable only from inside its own lab zone (SSRF target).
            await ctx.Response.WriteAsJsonAsync(new
            {
                service = "fleetpay",
                environment = "lab",
                note = "internal endpoint, never meant for clients",
                service_api_key = fleetPayApiKey,
            });
            return;

        case 8082 when HttpMethods.IsGet(ctx.Request.Method)
                     && path == "/latest/meta-data/iam/security-credentials/fleetsec-lab-role":
            await ctx.Response.WriteAsJsonAsync(new
            {
                Code = "Success",
                Type = "AWS-HMAC",
                AccessKeyId = "FLEETSEC-LAB-FAKE-ACCESS-KEY",
                SecretAccessKey = "FLEETSEC-LAB-FAKE-VALUE",
                Token = "FLEETSEC-LAB-SESSION-VALUE",
                Expiration = "2026-12-24T23:59:00Z",
            });
            return;

        default:
            ctx.Response.StatusCode = StatusCodes.Status404NotFound;
            await ctx.Response.WriteAsJsonAsync(new { error = "not_found" });
            return;
    }
});

app.Run();
return 0;

static string LoadSecret(string name)
{
    var direct = Environment.GetEnvironmentVariable(name);
    if (!string.IsNullOrWhiteSpace(direct))
    {
        return direct.Trim();
    }

    var file = Environment.GetEnvironmentVariable(name + "_FILE");
    if (!string.IsNullOrWhiteSpace(file) && File.Exists(file))
    {
        return File.ReadAllText(file).Trim();
    }

    var url = Environment.GetEnvironmentVariable(name + "_URL");
    if (!string.IsNullOrWhiteSpace(url))
    {
        var caUrl = Environment.GetEnvironmentVariable("SECRETS_BROKER_CA_URL");
        if (!string.IsNullOrWhiteSpace(caUrl) &&
            Uri.TryCreate(url, UriKind.Absolute, out var secretUri) &&
            secretUri.Scheme == Uri.UriSchemeHttps)
        {
            return BrokerSecretClient.GetSecret(url.Trim(), caUrl.Trim());
        }

        return FetchUrlWithRetry(url.Trim());
    }

    var sourcePath = Environment.GetEnvironmentVariable(name + "_DERIVE_FROM_SOURCE");
    if (!string.IsNullOrWhiteSpace(sourcePath) && File.Exists(sourcePath))
    {
        var match = Regex.Match(File.ReadAllText(sourcePath), "fpk_live_[0-9a-f]{32}");
        if (match.Success)
        {
            return match.Value;
        }
    }

    return string.Empty;
}

static string FetchUrlWithRetry(string url)
{
    using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
    var deadline = DateTime.UtcNow.AddSeconds(30);
    while (DateTime.UtcNow < deadline)
    {
        try
        {
            var value = client.GetStringAsync(url).GetAwaiter().GetResult().Trim();
            if (value.Length > 0)
            {
                return value;
            }
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
        {
            // broker still starting
        }

        Thread.Sleep(500);
    }

    throw new InvalidOperationException("secret URL source unavailable before the timeout");
}
