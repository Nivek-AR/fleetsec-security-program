namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// Bounded in-memory rate-limit store for the local lab. Every entry has an expiry (window end or
/// block end) and the map is capped: expired entries are swept and, if the cap is reached, the
/// entry that expires first is evicted. State never outlives its window, so nothing is permanent.
/// </summary>
public sealed class InMemoryRateLimitStore : IRateLimitStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly int _maxEntries;
    private readonly TimeProvider _time;

    public InMemoryRateLimitStore(int maxEntries = 10_000, TimeProvider? timeProvider = null)
    {
        _maxEntries = Math.Max(1, maxEntries);
        _time = timeProvider ?? TimeProvider.System;
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                Sweep(NowMs());
                return _entries.Count;
            }
        }
    }

    public Task<RateLimitDecision> HitAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            var nowMs = NowMs();
            Sweep(nowMs);
            _entries.TryGetValue(key, out var existing);
            var (state, decision) = RateLimitMath.Apply(existing?.State, nowMs, rule);
            _entries[key] = new Entry(state, RateLimitMath.ExpiryEpochSeconds(state, rule, nowMs));
            EnforceBound(nowMs, key);
            return Task.FromResult(decision);
        }
    }

    public Task<RateLimitDecision> PeekAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            var nowMs = NowMs();
            Sweep(nowMs);
            _entries.TryGetValue(key, out var existing);
            var (_, decision) = RateLimitMath.Peek(existing?.State, nowMs, rule);
            return Task.FromResult(decision);
        }
    }

    public Task ResetAsync(string key, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            _entries.Remove(key);
        }

        return Task.CompletedTask;
    }

    private long NowMs() => _time.GetUtcNow().ToUnixTimeMilliseconds();

    private void Sweep(long nowMs)
    {
        if (_entries.Count == 0)
        {
            return;
        }

        var nowSeconds = nowMs / 1000;
        List<string>? expired = null;
        foreach (var (key, entry) in _entries)
        {
            if (entry.ExpiresAtEpochSeconds <= nowSeconds)
            {
                (expired ??= new List<string>()).Add(key);
            }
        }

        if (expired is null)
        {
            return;
        }

        foreach (var key in expired)
        {
            _entries.Remove(key);
        }
    }

    private void EnforceBound(long nowMs, string keepKey)
    {
        while (_entries.Count > _maxEntries)
        {
            var victim = _entries
                .Where(pair => !string.Equals(pair.Key, keepKey, StringComparison.Ordinal))
                .OrderBy(pair => pair.Value.ExpiresAtEpochSeconds)
                .Select(pair => pair.Key)
                .FirstOrDefault();
            if (victim is null)
            {
                return;
            }

            _entries.Remove(victim);
        }
    }

    private sealed record Entry(RateLimitCounterState State, long ExpiresAtEpochSeconds);
}
