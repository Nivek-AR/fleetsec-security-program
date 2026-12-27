namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// Cached global readiness state for the rate-limit storage. Liveness never depends on the store;
/// readiness is false while the initial three-operation check is incomplete or while any data
/// operation is in a permanent failure, and stays true (degraded) during transient failures.
/// </summary>
public readonly record struct RateLimitReadiness(bool IsReady, string Status)
{
    public static RateLimitReadiness Starting() => new(false, "starting");

    public static RateLimitReadiness Ready() => new(true, "ready");

    public static RateLimitReadiness Degraded() => new(true, "degraded");

    public static RateLimitReadiness NotReady() => new(false, "not_ready");
}

public interface IRateLimitReadinessProvider
{
    /// <summary>Returns the current cached readiness without performing a storage query.</summary>
    RateLimitReadiness GetReadiness();
}

internal enum RateLimitDataOperation
{
    Read,
    Write,
    Delete,
}

internal enum RateLimitOperationHealth
{
    Unknown,
    Healthy,
    Transient,
    Permanent,
}

internal enum RateLimitOperationOutcome
{
    Success,
    Failure,
}

/// <summary>
/// Observes the exact DynamoDB data call that succeeded or failed. A ticket is taken before the
/// call starts so a stale outcome can never overwrite a newer observation of the same operation.
/// </summary>
internal interface IRateLimitOperationObserver
{
    long BeginOperation(RateLimitDataOperation operation);

    void CompleteOperation(RateLimitDataOperation operation, long ticket, Exception? failure = null);
}

/// <summary>
/// Implemented by the DynamoDB-backed store so readiness checks can invoke each data operation
/// directly (GetItem/PutItem/DeleteItem) without going through composite rate-limit operations.
/// </summary>
internal interface IRateLimitOperationSource : IRateLimitStore
{
    void AttachOperationObserver(IRateLimitOperationObserver? observer);

    Task ProbeReadAsync(string key, CancellationToken cancellationToken);

    Task ProbeWriteAsync(string key, string owner, long ttlEpochSeconds, CancellationToken cancellationToken);

    Task ProbeDeleteAsync(string key, string owner, CancellationToken cancellationToken);
}

/// <summary>
/// Reserved key namespace for readiness probes. RateLimiter keys always start with <c>ip:</c>,
/// <c>acct:</c> or <c>ip:...:acct:</c>, so this namespace can never collide with real counters.
/// </summary>
internal static class RateLimitProbeKeys
{
    public const string ReservedPrefix = "__fleetsec_probe__:";

    public static string ForInstance(string instanceId) => ReservedPrefix + instanceId;
}
