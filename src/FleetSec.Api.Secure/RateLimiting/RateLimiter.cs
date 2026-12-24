using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>Rate-limit rules and store selection, read from the environment with safe defaults.</summary>
public sealed record RateLimitOptions(
    RateLimitRule Ip,
    RateLimitRule Account,
    RateLimitRule Global,
    string StoreKind,
    int MaxInMemoryEntries,
    bool TrustProxy)
{
    public static RateLimitOptions FromEnvironment()
    {
        static int Int(string name, int fallback) =>
            int.TryParse(Environment.GetEnvironmentVariable(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) && value > 0
                ? value
                : fallback;

        static TimeSpan Seconds(string name, int fallback) => TimeSpan.FromSeconds(Int(name, fallback));

        var initialBlock = Seconds("AUTH_BLOCK_INITIAL_SECONDS", 30);
        var maxBlock = Seconds("AUTH_BLOCK_MAX_SECONDS", 900);

        return new RateLimitOptions(
            Ip: new RateLimitRule(
                "ip",
                RateLimitScope.Ip,
                Int("AUTH_IP_LIMIT", 30),
                Seconds("AUTH_IP_WINDOW_SECONDS", 60),
                initialBlock,
                maxBlock),
            Account: new RateLimitRule(
                "ip_account",
                RateLimitScope.Account,
                Int("AUTH_ACCOUNT_LIMIT", 5),
                Seconds("AUTH_ACCOUNT_WINDOW_SECONDS", 300),
                initialBlock,
                maxBlock),
            Global: new RateLimitRule(
                "global",
                RateLimitScope.Global,
                Int("AUTH_GLOBAL_LIMIT", 300),
                Seconds("AUTH_GLOBAL_WINDOW_SECONDS", 60),
                initialBlock,
                maxBlock),
            StoreKind: Environment.GetEnvironmentVariable("RATE_LIMIT_STORE") ?? "memory",
            MaxInMemoryEntries: Int("AUTH_MEMORY_MAX_ENTRIES", 10_000),
            TrustProxy: string.Equals(Environment.GetEnvironmentVariable("TRUST_PROXY"), "true", StringComparison.OrdinalIgnoreCase));
    }
}

/// <summary>
/// Progressive login throttling with three independent layers: global volume, per client IP and
/// per IP+account. Account keys hash the username, so the state never stores usernames and an
/// unknown account is throttled exactly like a known one (no user enumeration).
/// </summary>
public sealed class RateLimiter
{
    public const string GlobalKey = "global";

    private readonly IRateLimitStore _store;
    private readonly RateLimitRule _ipRule;
    private readonly RateLimitRule _accountRule;
    private readonly RateLimitRule _globalRule;

    public RateLimiter(IRateLimitStore store, RateLimitRule ipRule, RateLimitRule accountRule, RateLimitRule globalRule)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _ipRule = ipRule;
        _accountRule = accountRule;
        _globalRule = globalRule;
    }

    public static string IpKey(string clientIp) => "ip:" + clientIp;

    public static string AccountKey(string clientIp, string usernameHash) => "ip:" + clientIp + ":acct:" + usernameHash;

    /// <summary>Non-reversible short hash used to key per-account counters.</summary>
    public static string UsernameHash(string? username)
    {
        var normalized = (username ?? string.Empty).Trim().ToLowerInvariant();
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..16];
    }

    /// <summary>Counts one login attempt against the global volume and per-IP layers.</summary>
    public async Task<RateLimitDecision> RegisterAttemptAsync(string clientIp, CancellationToken cancellationToken = default)
    {
        var global = await _store.HitAsync(GlobalKey, _globalRule, cancellationToken);
        if (!global.Allowed)
        {
            return global;
        }

        var ip = await _store.HitAsync(IpKey(clientIp), _ipRule, cancellationToken);
        return ip.Allowed ? RateLimitDecision.Allow("volume") : ip;
    }

    /// <summary>Checks the IP+account block without spending an attempt.</summary>
    public Task<RateLimitDecision> CheckAccountAsync(string clientIp, string usernameHash, CancellationToken cancellationToken = default) =>
        _store.PeekAsync(AccountKey(clientIp, usernameHash), _accountRule, cancellationToken);

    /// <summary>Records a failed password for the IP+account layer (may return a temporary block).</summary>
    public Task<RateLimitDecision> RegisterFailureAsync(string clientIp, string usernameHash, CancellationToken cancellationToken = default) =>
        _store.HitAsync(AccountKey(clientIp, usernameHash), _accountRule, cancellationToken);

    /// <summary>Clears the IP+account layer after a successful login.</summary>
    public Task ResetAccountAsync(string clientIp, string usernameHash, CancellationToken cancellationToken = default) =>
        _store.ResetAsync(AccountKey(clientIp, usernameHash), cancellationToken);

    public static IRateLimitStore CreateStore(RateLimitOptions options) =>
        string.Equals(options.StoreKind, "dynamodb", StringComparison.OrdinalIgnoreCase)
            ? DynamoDbRateLimitStore.FromEnvironment()
            : new InMemoryRateLimitStore(options.MaxInMemoryEntries);
}
