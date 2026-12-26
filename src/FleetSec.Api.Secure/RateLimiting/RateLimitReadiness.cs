namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// Cached readiness state for the rate-limit storage. Liveness never depends on the store;
/// readiness is false only while starting or after a permanent configuration/permission failure,
/// and stays true (degraded) during a transient outage handled by the local fallback.
/// </summary>
public readonly record struct RateLimitReadiness(bool IsReady, string Status, string? Reason)
{
    public static RateLimitReadiness Starting() => new(false, "starting", null);

    public static RateLimitReadiness Ready() => new(true, "ready", null);

    public static RateLimitReadiness Degraded(string reason) => new(true, "degraded", reason);

    public static RateLimitReadiness NotReady(string reason) => new(false, "not_ready", reason);
}

public interface IRateLimitReadinessProvider
{
    /// <summary>Returns the current cached readiness without performing a storage query.</summary>
    RateLimitReadiness GetReadiness();
}
