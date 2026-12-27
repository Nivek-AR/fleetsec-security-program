using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using FleetSec.Lab.Protocol;
using Microsoft.AspNetCore.Server.Kestrel.Https;

// FleetSec.Secrets — in-memory secret broker for the secure zone of the local lab.
// Generates the JWT signing key, the separate account-key HMAC key and an independent random
// FleetPay credential for the secure zone. No secret value is written to files, Docker volumes
// or environment variables. Secrets are served only over mTLS to consumers that enrolled with a
// CSR from an explicitly mapped source address and present a client certificate signed by this
// broker's CA. The CA private key lives only in this process memory and is never exported.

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

using var authority = BrokerCertificateAuthority.Create();
var serverCert = authority.CreateServerCertificate();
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
            https.ClientCertificateValidation = (cert, _, _) => authority.ValidateClientCertificate(cert);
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
    "broker identity policy loaded: consumers={Consumers} default_deny=true client_cert_chain=broker_ca", policy.ConsumerCount);

app.MapGet("/health", () => Results.Text("ok", "text/plain"));
app.MapGet("/ca", () => Results.Text(authority.GetCaPem(), "application/x-pem-file"));

app.MapPost("/enroll", async (HttpContext ctx) =>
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

    using var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8);
    var csrPem = await reader.ReadToEndAsync();
    if (!authority.TrySignClientCertificate(csrPem, identity, out var certificatePem, out var error))
    {
        app.Logger.LogWarning(
            "broker.enroll denied identity={Identity} reason=invalid_csr detail={Detail} status=400",
            identity,
            error);
        return Results.Json(new { error = "invalid_csr" }, statusCode: StatusCodes.Status400BadRequest);
    }

    using var signed = X509Certificate2.CreateFromPem(certificatePem);
    if (!authority.ValidateClientCertificate(signed))
    {
        app.Logger.LogWarning("broker.enroll denied identity={Identity} reason=signed_cert_invalid status=500", identity);
        return Results.StatusCode(StatusCodes.Status500InternalServerError);
    }

    var thumbprint = CertificateFingerprint(signed);
    registeredCerts[thumbprint] = identity;
    app.Logger.LogInformation(
        "broker.enroll identity={Identity} cert_fingerprint={Fingerprint} status=200",
        identity,
        thumbprint[..16]);
    return Results.Text(certificatePem, "application/x-pem-file");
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

    if (!authority.ValidateClientCertificate(cert))
    {
        app.Logger.LogWarning("broker.secret denied secret={Secret} reason=invalid_cert_chain status=401", name);
        return Results.StatusCode(StatusCodes.Status401Unauthorized);
    }

    var thumbprint = CertificateFingerprint(cert);
    if (!registeredCerts.TryGetValue(thumbprint, out var identity))
    {
        app.Logger.LogWarning("broker.secret denied secret={Secret} reason=unregistered_cert status=401", name);
        return Results.StatusCode(StatusCodes.Status401Unauthorized);
    }

    var presentedName = cert.GetNameInfo(X509NameType.SimpleName, false);
    if (!string.Equals(presentedName, BrokerCertificateAuthority.ClientCommonName(identity), StringComparison.Ordinal))
    {
        app.Logger.LogWarning(
            "broker.secret denied identity={Identity} secret={Secret} reason=cert_identity_mismatch status=403",
            identity,
            name);
        return Results.StatusCode(StatusCodes.Status403Forbidden);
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

internal sealed class BrokerCertificateAuthority : IDisposable
{
    private const string ClientAuthOid = "1.3.6.1.5.5.7.3.2";
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    private readonly RSA _caKey;
    private readonly X509Certificate2 _caCert;

    private BrokerCertificateAuthority(RSA caKey, X509Certificate2 caCert) // gitleaks:allow false positive on parameter names; see suppressions.json
    {
        _caKey = caKey;
        _caCert = caCert;
    }

    public static BrokerCertificateAuthority Create()
    {
        var now = DateTimeOffset.UtcNow;
        var caKey = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=FleetSec Lab Broker CA",
            caKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign | X509KeyUsageFlags.DigitalSignature,
            true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        var caCert = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(2));
        return new BrokerCertificateAuthority(caKey, caCert);
    }

    public string GetCaPem() => _caCert.ExportCertificatePem();

    public X509Certificate2 CreateServerCertificate()
    {
        var now = DateTimeOffset.UtcNow;
        using var serverKey = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=secrets-broker",
            serverKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new(ServerAuthOid) }, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("secrets-broker");
        san.AddDnsName("localhost");
        request.CertificateExtensions.Add(san.Build());
        using var issued = request.Create(
            _caCert,
            now.AddMinutes(-5),
            now.AddDays(1),
            RandomNumberGenerator.GetBytes(16));
        using var withKey = issued.CopyWithPrivateKey(serverKey);
        return X509CertificateLoader.LoadPkcs12(
            withKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet,
            null);
    }

    public bool TrySignClientCertificate(string csrPem, string identity, out string certificatePem, out string error)
    {
        certificatePem = string.Empty;
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(csrPem))
        {
            error = "empty_csr";
            return false;
        }

        CertificateRequest csr;
        try
        {
            csr = CertificateRequest.LoadSigningRequestPem(
                csrPem,
                HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.Default,
                RSASignaturePadding.Pkcs1);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            error = "csr_parse_failed";
            return false;
        }

        if (csr.PublicKey.GetRSAPublicKey() is null)
        {
            error = "unsupported_key";
            return false;
        }

        try
        {
            var request = new CertificateRequest(
                new X500DistinguishedName($"CN={ClientCommonName(identity)}"),
                csr.PublicKey,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            request.CertificateExtensions.Add(
                new X509EnhancedKeyUsageExtension(new OidCollection { new(ClientAuthOid) }, false));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            var now = DateTimeOffset.UtcNow;
            using var issued = request.Create(
                _caCert,
                now.AddMinutes(-1),
                now.AddHours(12),
                RandomNumberGenerator.GetBytes(16));
            certificatePem = issued.ExportCertificatePem();
            return true;
        }
        catch (CryptographicException)
        {
            error = "csr_sign_failed";
            return false;
        }
    }

    public bool ValidateClientCertificate(X509Certificate2? certificate)
    {
        if (certificate is null)
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_caCert);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid(ClientAuthOid));
        return chain.Build(certificate);
    }

    public static string ClientCommonName(string identity)
    {
        var safe = new string(identity.Where(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.').ToArray());
        if (safe.Length == 0)
        {
            safe = "unknown";
        }

        return $"fleetsec-consumer-{safe}";
    }

    public void Dispose()
    {
        _caCert.Dispose();
        _caKey.Dispose();
    }
}
