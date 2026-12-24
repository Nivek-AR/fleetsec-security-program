using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

// FleetSec.Secrets — in-memory secret broker for the local lab.
// Generates the JWT signing key, the separate account-key HMAC key and derives the synthetic
// V-10 FleetPay credential from the vulnerable source. Nothing is written to files, Docker
// volumes or container environment variables: values live only in this process memory and are
// served on the internal lab network to Secure and the simulated FleetPay service.

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(options => options.SingleLine = true);
builder.WebHost.UseUrls(Environment.GetEnvironmentVariable("SECRETS_URLS") ?? "http://0.0.0.0:8090");

var jwtKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
var accountHmacKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));

var vulnerableSource = Environment.GetEnvironmentVariable("FLEETSEC_VULNERABLE_SOURCE") ?? "/src/FleetPay.cs";
if (!File.Exists(vulnerableSource))
{
    Console.Error.WriteLine($"FATAL: vulnerable source not found at {vulnerableSource}");
    return 1;
}

var match = Regex.Match(File.ReadAllText(vulnerableSource), "fpk_live_[0-9a-f]{32}");
if (!match.Success)
{
    Console.Error.WriteLine("FATAL: synthetic FleetPay credential pattern not found in the vulnerable source");
    return 1;
}

var fleetPayKey = match.Value;
var app = builder.Build();

// Log fingerprints only, never the secret values.
app.Logger.LogInformation(
    "fleetsec secrets broker ready in memory (jwt_fingerprint={Jwt} hmac_fingerprint={Hmac} fleetpay_fingerprint={FleetPay})",
    Fingerprint(jwtKey),
    Fingerprint(accountHmacKey),
    Fingerprint(fleetPayKey));

app.MapGet("/health", () => Results.Text("ok", "text/plain"));
app.MapGet("/secrets/jwt-signing-key", () => Results.Text(jwtKey, "text/plain"));
app.MapGet("/secrets/account-hmac-key", () => Results.Text(accountHmacKey, "text/plain"));
app.MapGet("/secrets/fleetpay-api-key", () => Results.Text(fleetPayKey, "text/plain"));

app.Run();
return 0;

static string Fingerprint(string value) =>
    Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)).AsSpan(0, 8));
