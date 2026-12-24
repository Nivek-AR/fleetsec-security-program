namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// Pluggable state store for the login rate limiter. Two implementations ship with Secure:
/// a bounded in-memory store for the local lab and a DynamoDB store (TTL) that shares state
/// between replicas in AWS.
/// </summary>
public interface IRateLimitStore
{
    /// <summary>Counts one attempt for <paramref name="key"/> and returns the decision.</summary>
    Task<RateLimitDecision> HitAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default);

    /// <summary>Reports the current block for <paramref name="key"/> without counting an attempt.</summary>
    Task<RateLimitDecision> PeekAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default);

    /// <summary>Clears the state for <paramref name="key"/> (used after a successful login).</summary>
    Task ResetAsync(string key, CancellationToken cancellationToken = default);
}
