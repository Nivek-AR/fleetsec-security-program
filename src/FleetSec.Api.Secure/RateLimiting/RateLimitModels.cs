namespace FleetSec.Api.Secure.RateLimiting;

public enum RateLimitScope
{
    Ip,
    IpAccount,
    Account,
    Global,
}

/// <summary>One progressive limit: N attempts per window, then a temporary block that grows with strikes.</summary>
public sealed record RateLimitRule(
    string Name,
    RateLimitScope Scope,
    int Limit,
    TimeSpan Window,
    TimeSpan InitialBlock,
    TimeSpan MaxBlock);

public sealed record RateLimitDecision(bool Allowed, string RuleName, int RetryAfterSeconds)
{
    public static RateLimitDecision Allow(string ruleName) => new(true, ruleName, 0);

    public static RateLimitDecision Block(string ruleName, int retryAfterSeconds) =>
        new(false, ruleName, Math.Max(1, retryAfterSeconds));
}

public sealed record RateLimitCounterState(long Count, long WindowStartMs, long BlockedUntilMs, int Strikes);

/// <summary>
/// Pure state transition shared by every store, so memory and DynamoDB behave identically.
/// Blocks are always temporary and grow progressively (InitialBlock * 2^(strikes-1), capped by
/// MaxBlock); strikes decay after a quiet period, so there are no permanent locks.
/// </summary>
public static class RateLimitMath
{
    public static (RateLimitCounterState State, RateLimitDecision Decision) Apply(
        RateLimitCounterState? state,
        long nowMs,
        RateLimitRule rule)
    {
        if (state is not null && state.BlockedUntilMs > nowMs)
        {
            return (state, RateLimitDecision.Block(rule.Name, (int)Math.Ceiling((state.BlockedUntilMs - nowMs) / 1000.0)));
        }

        var strikes = state?.Strikes ?? 0;
        var windowStart = state?.WindowStartMs ?? nowMs;
        var count = state?.Count ?? 0;

        if (state is null || nowMs - windowStart >= (long)rule.Window.TotalMilliseconds)
        {
            var quietSince = state is null ? nowMs : Math.Max(state.WindowStartMs, state.BlockedUntilMs);
            if (state is not null && nowMs - quietSince >= (long)rule.MaxBlock.TotalMilliseconds)
            {
                strikes = 0;
            }

            windowStart = nowMs;
            count = 0;
        }

        count++;
        if (count > rule.Limit)
        {
            strikes = Math.Min(strikes + 1, 10);
            var blockMs = Math.Min(
                rule.InitialBlock.TotalMilliseconds * Math.Pow(2, strikes - 1),
                rule.MaxBlock.TotalMilliseconds);
            var blockedUntil = nowMs + (long)blockMs;
            var blocked = new RateLimitCounterState(count, windowStart, blockedUntil, strikes);
            return (blocked, RateLimitDecision.Block(rule.Name, (int)Math.Ceiling(blockMs / 1000.0)));
        }

        return (new RateLimitCounterState(count, windowStart, 0, strikes), RateLimitDecision.Allow(rule.Name));
    }

    public static (RateLimitCounterState State, RateLimitDecision Decision) Peek(
        RateLimitCounterState? state,
        long nowMs,
        RateLimitRule rule)
    {
        if (state is not null && state.BlockedUntilMs > nowMs)
        {
            return (state, RateLimitDecision.Block(rule.Name, (int)Math.Ceiling((state.BlockedUntilMs - nowMs) / 1000.0)));
        }

        return (state ?? new RateLimitCounterState(0, nowMs, 0, 0), RateLimitDecision.Allow(rule.Name));
    }

    /// <summary>Epoch seconds after which the stored state is irrelevant; used as the DynamoDB TTL.</summary>
    public static long ExpiryEpochSeconds(RateLimitCounterState state, RateLimitRule rule, long nowMs)
    {
        var expiresAtMs = Math.Max(state.WindowStartMs + (long)rule.Window.TotalMilliseconds, state.BlockedUntilMs);
        var expiresAt = Math.Max(expiresAtMs, nowMs);
        return (expiresAt / 1000) + 60;
    }
}
