using System.Globalization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>Rate-limit rules and store selection, read from the environment with safe defaults.</summary>
public sealed record RateLimitOptions(
    RateLimitRule Ip,
    RateLimitRule IpAccount,
    RateLimitRule Account,
    RateLimitRule GlobalDetection,
    string StoreKind,
    int MaxInMemoryEntries)
{
    /// <summary>Per-operation budget for one DynamoDB call before it is treated as a timeout.</summary>
    public TimeSpan DynamoOperationTimeout { get; init; } = TimeSpan.FromSeconds(3);

    /// <summary>SDK retries on top of the first attempt; throttling after retries is transient.</summary>
    public int DynamoMaxRetries { get; init; } = 1;

    /// <summary>Cooldown before a single controlled recovery probe is allowed again.</summary>
    public TimeSpan BreakerOpenDuration { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>Base interval for selective readiness recovery checks while an operation is permanently failing.</summary>
    public TimeSpan DynamoReadinessProbeInterval { get; init; } = TimeSpan.FromSeconds(2);

    public static RateLimitOptions FromEnvironment()
    {
        static int PositiveInt(string name, int fallback) =>
            int.TryParse(Environment.GetEnvironmentVariable(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value) && value > 0
                ? value
                : fallback;

        static int ClampedInt(string name, int fallback, int minimum, int maximum) =>
            int.TryParse(Environment.GetEnvironmentVariable(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var value)
                ? Math.Clamp(value, minimum, maximum)
                : fallback;

        static TimeSpan Seconds(string name, int fallback) => TimeSpan.FromSeconds(PositiveInt(name, fallback));

        var initialBlock = Seconds("AUTH_BLOCK_INITIAL_SECONDS", 30);
        var maxBlock = Seconds("AUTH_BLOCK_MAX_SECONDS", 900);

        return new RateLimitOptions(
            Ip: new RateLimitRule(
                "ip",
                RateLimitScope.Ip,
                PositiveInt("AUTH_IP_LIMIT", 30),
                Seconds("AUTH_IP_WINDOW_SECONDS", 60),
                initialBlock,
                maxBlock),
            IpAccount: new RateLimitRule(
                "ip_account",
                RateLimitScope.IpAccount,
                PositiveInt("AUTH_IP_ACCOUNT_LIMIT", 5),
                Seconds("AUTH_IP_ACCOUNT_WINDOW_SECONDS", 300),
                initialBlock,
                maxBlock),
            Account: new RateLimitRule(
                "account",
                RateLimitScope.Account,
                PositiveInt("AUTH_ACCOUNT_LIMIT", 10),
                Seconds("AUTH_ACCOUNT_WINDOW_SECONDS", 300),
                initialBlock,
                maxBlock),
            GlobalDetection: new RateLimitRule(
                "global_detect",
                RateLimitScope.Global,
                PositiveInt("AUTH_GLOBAL_LIMIT", 300),
                Seconds("AUTH_GLOBAL_WINDOW_SECONDS", 60),
                initialBlock,
                maxBlock),
            StoreKind: Environment.GetEnvironmentVariable("RATE_LIMIT_STORE") ?? "memory",
            MaxInMemoryEntries: PositiveInt("AUTH_MEMORY_MAX_ENTRIES", 10_000))
        {
            DynamoOperationTimeout = TimeSpan.FromMilliseconds(
                ClampedInt("AUTH_DYNAMO_TIMEOUT_MS", 3000, 100, 5000)),
            DynamoMaxRetries = ClampedInt("AUTH_DYNAMO_MAX_RETRIES", 1, 0, 3),
            BreakerOpenDuration = TimeSpan.FromSeconds(
                ClampedInt("AUTH_DYNAMO_BREAKER_SECONDS", 30, 1, 300)),
            DynamoReadinessProbeInterval = TimeSpan.FromMilliseconds(
                ClampedInt("AUTH_DYNAMO_READINESS_INTERVAL_MS", 2000, 500, 30_000)),
        };
    }
}

/// <summary>
/// Progressive login throttling with independent layers over <see cref="IRateLimitStore"/>:
/// per IP, per IP+account and per account across all IPs (HMAC-protected normalized username).
/// The global volume layer is detection-only (<see cref="GlobalAttemptMonitor"/>): it never
/// rejects, so it cannot lock every account out of the login endpoint.
/// </summary>
public sealed class RateLimiter
{
    private readonly IRateLimitStore _store;
    private readonly RateLimitRule _ipRule;
    private readonly RateLimitRule _ipAccountRule;
    private readonly RateLimitRule _accountRule;
    private readonly AccountKeyHasher _accountHasher;
    private readonly GlobalAttemptMonitor _globalMonitor;

    public RateLimiter(
        IRateLimitStore store,
        RateLimitOptions options,
        AccountKeyHasher accountHasher,
        ILogger logger,
        TimeProvider? timeProvider = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        ArgumentNullException.ThrowIfNull(options);
        _accountHasher = accountHasher ?? throw new ArgumentNullException(nameof(accountHasher));
        _ipRule = options.Ip;
        _ipAccountRule = options.IpAccount;
        _accountRule = options.Account;
        _globalMonitor = new GlobalAttemptMonitor(options.GlobalDetection, logger, timeProvider);
    }

    public GlobalAttemptMonitor GlobalMonitor => _globalMonitor;

    public static string IpKey(string clientIp) => "ip:" + clientIp;

    public static string IpAccountKey(string clientIp, string accountHash) => "ip:" + clientIp + ":acct:" + accountHash;

    public static string AccountKey(string accountHash) => "acct:" + accountHash;

    /// <summary>HMAC-protected key for the normalized username; the username itself is never stored.</summary>
    public string HashAccount(string? username) => _accountHasher.HashUsername(username);

    /// <summary>Counts one login attempt against the global detection signal and the per-IP layer.</summary>
    public async Task<RateLimitDecision> RegisterAttemptAsync(string clientIp, CancellationToken cancellationToken = default)
    {
        // Detection only: never rejects, never uses a shared counter item.
        _globalMonitor.Record();
        return await _store.HitAsync(IpKey(clientIp), _ipRule, cancellationToken);
    }

    /// <summary>Checks the per IP+account block without spending an attempt.</summary>
    public Task<RateLimitDecision> CheckIpAccountAsync(string clientIp, string accountHash, CancellationToken cancellationToken = default) =>
        _store.PeekAsync(IpAccountKey(clientIp, accountHash), _ipAccountRule, cancellationToken);

    /// <summary>Checks the per-account block across all IPs without spending an attempt.</summary>
    public Task<RateLimitDecision> CheckAccountAsync(string accountHash, CancellationToken cancellationToken = default) =>
        _store.PeekAsync(AccountKey(accountHash), _accountRule, cancellationToken);

    /// <summary>Records a failed password for the IP+account layer.</summary>
    public Task<RateLimitDecision> RegisterIpAccountFailureAsync(string clientIp, string accountHash, CancellationToken cancellationToken = default) =>
        _store.HitAsync(IpAccountKey(clientIp, accountHash), _ipAccountRule, cancellationToken);

    /// <summary>Records a failed password for the per-account layer shared across all IPs.</summary>
    public Task<RateLimitDecision> RegisterAccountFailureAsync(string accountHash, CancellationToken cancellationToken = default) =>
        _store.HitAsync(AccountKey(accountHash), _accountRule, cancellationToken);

    /// <summary>Clears both account-scoped layers after a successful login.</summary>
    public async Task ResetAfterSuccessAsync(string clientIp, string accountHash, CancellationToken cancellationToken = default)
    {
        await _store.ResetAsync(IpAccountKey(clientIp, accountHash), cancellationToken);
        await _store.ResetAsync(AccountKey(accountHash), cancellationToken);
    }

    public static IRateLimitStore CreateStore(
        RateLimitOptions options,
        ILogger? logger = null,
        TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.Equals(options.StoreKind, "dynamodb", StringComparison.OrdinalIgnoreCase))
        {
            var effectiveLogger = logger ?? NullLogger.Instance;
            var primary = DynamoDbRateLimitStore.FromEnvironment(options);
            var fallback = new InMemoryRateLimitStore(options.MaxInMemoryEntries, timeProvider, effectiveLogger);
            return new DegradingRateLimitStore(primary, fallback, options, effectiveLogger, timeProvider);
        }

        return new InMemoryRateLimitStore(options.MaxInMemoryEntries, timeProvider, logger);
    }
}
