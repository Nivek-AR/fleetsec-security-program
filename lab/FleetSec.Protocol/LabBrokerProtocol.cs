using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace FleetSec.Lab.Protocol;

/// <summary>
/// Explicit consumer-identity map enforced by the secure-zone secrets broker.
/// Each entry maps a Docker-assigned source IP address in the secure zone to one consumer identity
/// and the exact secret names that identity may retrieve. Anything not listed is denied.
/// The map contains no secret values; only identities, synthetic lab addresses and secret names.
/// </summary>
public sealed class BrokerIdentityPolicy
{
    private readonly Dictionary<string, string> _identityByIp;
    private readonly Dictionary<string, HashSet<string>> _allowedBySecretName;

    private BrokerIdentityPolicy(
        Dictionary<string, string> identityByIp,
        Dictionary<string, HashSet<string>> allowedBySecretName)
    {
        _identityByIp = identityByIp;
        _allowedBySecretName = allowedBySecretName;
    }

    public int ConsumerCount => _allowedBySecretName.Count;

    /// <summary>Parses <c>identity@ip=secret1,secret2;identity2@ip=secret</c>; empty means deny all.</summary>
    public static BrokerIdentityPolicy Parse(string? specification)
    {
        var identityByIp = new Dictionary<string, string>(StringComparer.Ordinal);
        var allowed = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(specification))
        {
            return new BrokerIdentityPolicy(identityByIp, allowed);
        }

        foreach (var rawEntry in specification.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var equals = rawEntry.IndexOf('=');
            if (equals <= 0 || equals == rawEntry.Length - 1)
            {
                throw new FormatException("BROKER_IDENTITY_MAP entry must be identity@ip=secret[,secret].");
            }

            var left = rawEntry[..equals].Trim();
            var right = rawEntry[(equals + 1)..].Trim();
            var at = left.LastIndexOf('@');
            if (at <= 0 || at == left.Length - 1)
            {
                throw new FormatException("BROKER_IDENTITY_MAP entry must be identity@ip=secret[,secret].");
            }

            var identity = left[..at].Trim();
            var ipText = left[(at + 1)..].Trim();
            if (!IPAddress.TryParse(ipText, out var address))
            {
                throw new FormatException($"BROKER_IDENTITY_MAP contains an invalid IP address for identity '{identity}'.");
            }

            var normalizedIp = NormalizeAddress(address);
            if (identityByIp.ContainsKey(normalizedIp) || allowed.ContainsKey(identity))
            {
                throw new FormatException("BROKER_IDENTITY_MAP contains a duplicate identity or source address.");
            }

            var secrets = new HashSet<string>(
                right.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                StringComparer.Ordinal);
            if (secrets.Count == 0)
            {
                throw new FormatException($"BROKER_IDENTITY_MAP identity '{identity}' has no allowed secrets.");
            }

            identityByIp[normalizedIp] = identity;
            allowed[identity] = secrets;
        }

        return new BrokerIdentityPolicy(identityByIp, allowed);
    }

    public bool TryResolveIdentity(IPAddress? address, out string identity)
    {
        if (address is null)
        {
            identity = string.Empty;
            return false;
        }

        return _identityByIp.TryGetValue(NormalizeAddress(address), out identity!);
    }

    public bool IsAllowed(string identity, string secretName) =>
        _allowedBySecretName.TryGetValue(identity, out var secrets) && secrets.Contains(secretName);

    public static string NormalizeAddress(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        return address.ToString();
    }
}

/// <summary>
/// Authenticated broker client used by Secure and the secure-zone simulated service. Each process
/// generates an ephemeral private key in memory, sends only its public-key CSR to the broker from
/// its explicitly mapped source address, receives a CA-signed client certificate, and then
/// retrieves only the secrets the broker policy allows for its identity. No private key, secret
/// value or certificate file is written to disk, environment variables or image layers.
/// </summary>
public static class BrokerSecretClient
{
    private static readonly object Gate = new();
    private static readonly Dictionary<string, BrokerSession> Sessions = new(StringComparer.Ordinal);
    private static readonly ConcurrentDictionary<string, string> SecretCache = new(StringComparer.Ordinal);

    public static string GetSecret(string secretUrl, string caUrl)
    {
        if (SecretCache.TryGetValue(secretUrl, out var cached))
        {
            return cached;
        }

        lock (Gate)
        {
            if (SecretCache.TryGetValue(secretUrl, out cached))
            {
                return cached;
            }

            var value = FetchFresh(secretUrl, caUrl);
            SecretCache[secretUrl] = value;
            return value;
        }
    }

    private static string FetchFresh(string secretUrl, string caUrl)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        Exception? last = null;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                var session = GetOrCreateSession(caUrl);
                var response = session.Client.GetAsync(secretUrl).GetAwaiter().GetResult();
                if (response.StatusCode == System.Net.HttpStatusCode.OK)
                {
                    var text = response.Content.ReadAsStringAsync().GetAwaiter().GetResult().Trim();
                    if (text.Length > 0)
                    {
                        return text;
                    }

                    throw new InvalidOperationException("Broker returned an empty secret.");
                }

                if (response.StatusCode is System.Net.HttpStatusCode.Unauthorized or System.Net.HttpStatusCode.Forbidden)
                {
                    throw new InvalidOperationException(
                        $"Broker denied secret retrieval (HTTP {(int)response.StatusCode}).");
                }
            }
            catch (InvalidOperationException)
            {
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or ObjectDisposedException)
            {
                last = ex;
            }

            Thread.Sleep(500);
        }

        throw new InvalidOperationException(
            "Could not reach the authenticated secrets broker" + (last is null ? "." : " before the timeout."));
    }

    private static BrokerSession GetOrCreateSession(string caUrl)
    {
        if (Sessions.TryGetValue(caUrl, out var existing))
        {
            return existing;
        }

        var ca = FetchCa(caUrl);
        var baseUri = new Uri(caUrl);
        // The CA URL is http://secrets-broker:8090/ca; derive the HTTPS broker origin from it.
        var brokerOrigin = new UriBuilder(new Uri(baseUri, "/enroll")) { Scheme = Uri.UriSchemeHttps, Port = 8443 }.Uri;

        // The consumer generates its keypair locally; only the public-key CSR leaves the process.
        var clientKey = RSA.Create(2048);
        var csrRequest = new CertificateRequest(
            "CN=fleetsec-lab-consumer",
            clientKey,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        csrRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        csrRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, false));
        csrRequest.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.2") }, false));
        var csrPem = csrRequest.CreateSigningRequestPem();

        using var enrollHandler = new HttpClientHandler
        {
            UseProxy = false,
            AllowAutoRedirect = false,
        };
        enrollHandler.ServerCertificateCustomValidationCallback = (_, serverCert, _, _) =>
            serverCert is not null && VerifyWithCa(serverCert, ca);
        using var enrollClient = new HttpClient(enrollHandler) { Timeout = TimeSpan.FromSeconds(10) };
        var enroll = enrollClient.PostAsync(
            brokerOrigin,
            new StringContent(csrPem, Encoding.UTF8, "application/x-pem-file")).GetAwaiter().GetResult();
        if (!enroll.IsSuccessStatusCode)
        {
            clientKey.Dispose();
            throw new InvalidOperationException(
                $"Broker enrollment denied (HTTP {(int)enroll.StatusCode}); consumer is not authorized.");
        }

        var signedPem = enroll.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        using var signedPublic = X509Certificate2.CreateFromPem(signedPem);
        using var withPrivateKey = signedPublic.CopyWithPrivateKey(clientKey);
        // Export/import the consumer's own ephemeral PFX only in memory; the private key never travels.
        var clientCertificate = X509CertificateLoader.LoadPkcs12(
            withPrivateKey.Export(X509ContentType.Pfx),
            null,
            X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet,
            null);

        var handler = new HttpClientHandler
        {
            ClientCertificateOptions = ClientCertificateOption.Manual,
            UseProxy = false,
            AllowAutoRedirect = false,
        };
        handler.ClientCertificates.Add(clientCertificate);
        handler.ServerCertificateCustomValidationCallback = (_, serverCert, _, _) =>
            serverCert is not null && VerifyWithCa(serverCert, ca);
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
        var session = new BrokerSession(ca, clientKey, clientCertificate, client);
        Sessions[caUrl] = session;
        return session;
    }

    private static X509Certificate2 FetchCa(string caUrl)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        Exception? last = null;
        using var plain = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                var pem = plain.GetStringAsync(caUrl).GetAwaiter().GetResult();
                return X509Certificate2.CreateFromPem(pem);
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or CryptographicException)
            {
                last = ex;
                Thread.Sleep(500);
            }
        }

        throw new InvalidOperationException(
            "Could not obtain the broker CA certificate" + (last is null ? "." : " before the timeout."));
    }

    private static bool VerifyWithCa(X509Certificate2 serverCertificate, X509Certificate2 ca)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(ca);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
        return chain.Build(serverCertificate);
    }

    private sealed record BrokerSession(
        X509Certificate2 Ca,
        RSA ClientKey,
        X509Certificate2 ClientCertificate,
        HttpClient Client);
}
