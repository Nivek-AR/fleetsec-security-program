using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using FleetSec.Lab.Protocol;
using Microsoft.AspNetCore.Server.Kestrel.Https;

// FleetSec.Secrets — in-memory secret broker for the secure zone of the local lab.
// Generates the JWT signing key, the separate account-key HMAC key and an independent random
// FleetPay credential for the secure zone. No value is written to files, Docker volumes or
// environment variables. Secrets are served only over mTLS to consumers that enrolled from an
// explicitly mapped source address and whose certificate identity is allowed that secret name.

var mapSpec = Environment.GetEnvironmentVariable("BROKER_IDENTITY_MAP");
BrokerIdentityPolicy policy;
try
{
    policy = BrokerIdentityPolicy.Parse(mapSpec);
}
catch (FormatException ex)
{
    Console.Error.WriteLine($"FATAL: {ex.Message}");
    return 1;
}

if (policy.ConsumerCount == 0)
{
    Console.Error.WriteLine("FATAL: BROKER_IDENTITY_MAP is empty; denying all consumers.");
    return 1;
}

var jwtKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
var accountHmacKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
// Independent random credential for the secure-zone FleetPay simulation; never derived from or
// equal to the synthetic credential embedded in FleetSec.Api.Vulnerable.
var fleetPayKey = "fps_live_" + Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
var secrets = new Dictionary<string, string>(StringComparer.Ordinal)
{
    ["jwt-signing-key"] = jwtKey,
    ["account-hmac-key"] = accountHmacKey,
    ["fleetpay-api-key"] = fleetPayKey,
};

var (caCert, serverCert) = CreateCertificates();
var registeredCerts = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);

var builder = WebApplication.CreateBuilder(args);
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(options => options.SingleLine = true);
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.ListenAnyIP(8090);
    kestrel.ListenAnyIP(8443, listen =>
    {
        listen.UseHttps(serverCert, https =>
        {
            https.ClientCertificateMode = ClientCertificateMode.AllowCertificate;
            https.ClientCertificateValidation = (_, _, _) => true;
        });
    });
});

var app = builder.Build();

app.Logger.LogInformation(
    "fleetsec secrets broker ready in memory (jwt_fingerprint={Jwt} hmac_fingerprint={Hmac} fleetpay_fingerprint={FleetPay})",
    Fingerprint(jwtKey),
    Fingerprint(accountHmacKey),
    Fingerprint(fleetPayKey));
app.Logger.LogInformation(
    "broker identity policy loaded: consumers={Consumers} default_deny=true", policy.ConsumerCount);

app.MapGet("/health", () => Results.Text("ok", "text/plain"));
app.MapGet("/ca", () => Results.Text(caCert.ExportCertificatePem(), "application/x-pem-file"));

app.MapPost("/enroll", (HttpContext ctx) =>
{
    if (!IsTlsBrokerPort(ctx))
    {
        return Results.NotFound();
    }

    if (!policy.TryResolveIdentity(ctx.Connection.RemoteIpAddress, out var identity))
    {
        app.Logger.LogWarning("broker.enroll denied reason=source_not_mapped status=403");
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    var cert = ctx.Connection.ClientCertificate;
    if (cert is null)
    {
        app.Logger.LogWarning("broker.enroll denied identity={Identity} reason=missing_client_cert status=401", identity);
        return Results.StatusCode(StatusCodes.Status401Unauthorized);
    }

    var thumbprint = CertificateFingerprint(cert);
    registeredCerts[thumbprint] = identity;
    app.Logger.LogInformation(
        "broker.enroll identity={Identity} cert_fingerprint={Fingerprint} status=200",
        identity,
        thumbprint[..16]);
    return Results.Json(new { identity });
});

app.MapGet("/secrets/{name}", (HttpContext ctx, string name) =>
{
    if (!IsTlsBrokerPort(ctx))
    {
        return Results.NotFound();
    }

    var cert = ctx.Connection.ClientCertificate;
    if (cert is null)
    {
        app.Logger.LogWarning("broker.secret denied secret={Secret} reason=missing_client_cert status=401", name);
        return Results.StatusCode(StatusCodes.Status401Unauthorized);
    }

    var thumbprint = CertificateFingerprint(cert);
    if (!registeredCerts.TryGetValue(thumbprint, out var identity))
    {
        app.Logger.LogWarning("broker.secret denied secret={Secret} reason=unregistered_cert status=401", name);
        return Results.StatusCode(StatusCodes.Status401Unauthorized);
    }

    if (!policy.TryResolveIdentity(ctx.Connection.RemoteIpAddress, out var currentIdentity) ||
        !string.Equals(currentIdentity, identity, StringComparison.Ordinal))
    {
        app.Logger.LogWarning(
            "broker.secret denied identity={Identity} secret={Secret} reason=source_mismatch status=403",
            identity,
            name);
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    if (!policy.IsAllowed(identity, name))
    {
        app.Logger.LogWarning(
            "broker.secret denied identity={Identity} secret={Secret} reason=not_in_policy status=403",
            identity,
            name);
        return Results.StatusCode(StatusCodes.Status403Forbidden);
    }

    if (!secrets.TryGetValue(name, out var value))
    {
        app.Logger.LogWarning(
            "broker.secret denied identity={Identity} secret={Secret} reason=unknown_secret status=404",
            identity,
            name);
        return Results.StatusCode(StatusCodes.Status404NotFound);
    }

    app.Logger.LogInformation(
        "broker.secret allowed identity={Identity} secret={Secret} status=200", identity, name);
    return Results.Text(value, "text/plain");
});

app.Run();
return 0;

static bool IsTlsBrokerPort(HttpContext context) =>
    context.Request.IsHttps && context.Connection.LocalPort == 8443;

static string CertificateFingerprint(X509Certificate2 certificate) =>
    Convert.ToHexString(SHA256.HashData(certificate.RawData));

static string Fingerprint(string value) =>
    Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)).AsSpan(0, 8));

static (X509Certificate2 Ca, X509Certificate2 Server) CreateCertificates()
{
    var now = DateTimeOffset.UtcNow;
    using var caKey = RSA.Create(2048);
    var caRequest = new CertificateRequest(
        "CN=FleetSec Lab Broker CA",
        caKey,
        HashAlgorithmName.SHA256,
        RSASignaturePadding.Pkcs1);
    caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
        X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
        true));
    caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
    using var caSelfSigned = caRequest.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(2));
    var caCert = X509CertificateLoader.LoadPkcs12(
        caSelfSigned.Export(X509ContentType.Pfx),
        null,
        X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet,
        null);

    using var serverKey = RSA.Create(2048);
    var serverRequest = new CertificateRequest(
        "CN=secrets-broker",
        serverKey,
        HashAlgorithmName.SHA256,
        RSASignaturePadding.Pkcs1);
    serverRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
    serverRequest.CertificateExtensions.Add(new X509KeyUsageExtension(
        X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
        true));
    serverRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
        new OidCollection { new("1.3.6.1.5.5.7.3.1") },
        false));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName("secrets-broker");
    san.AddDnsName("localhost");
    serverRequest.CertificateExtensions.Add(san.Build());
    using var serverPublic = serverRequest.Create(
        caCert,
        now.AddMinutes(-5),
        now.AddDays(1),
        RandomNumberGenerator.GetBytes(16));
    using var withKey = serverPublic.CopyWithPrivateKey(serverKey);
    var serverCert = X509CertificateLoader.LoadPkcs12(
        withKey.Export(X509ContentType.Pfx),
        null,
        X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet,
        null);
    return (caCert, serverCert);
}
