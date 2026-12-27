using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// Bounded in-memory rate-limit store for the local lab and for the controlled degradation
/// fallback. Entries expire logically (window end or block end) and are swept on every
/// operation. Active blocks are never evicted. If the capacity is reached by unexpired entries,
/// new keys are rejected temporarily with a bounded 429 (never a 500 and never unthrottled);
/// existing counters keep their state until they expire. Saturation is observable once per
/// capacity episode through a structured low-cardinality log event.
/// </summary>
public sealed class InMemoryRateLimitStore : IRateLimitStore, IRateLimitReadinessProvider
{
    private readonly object _gate = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly int _maxEntries;
    private readonly TimeProvider _time;
    private readonly ILogger _logger;
    private bool _saturated;

    public InMemoryRateLimitStore(
        int maxEntries = 10_000,
        TimeProvider? timeProvider = null,
        ILogger? logger = null)
    {
        _maxEntries = Math.Max(1, maxEntries);
        _time = timeProvider ?? TimeProvider.System;
        _logger = logger ?? NullLogger.Instance;
    }

    public int Capacity => _maxEntries;

    public RateLimitReadiness GetReadiness() => RateLimitReadiness.Ready();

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

    /// <summary>True while new keys are being rejected because unexpired entries fill the capacity.</summary>
    public bool IsSaturated
    {
        get
        {
            lock (_gate)
            {
                Sweep(NowMs());
                return _saturated;
            }
        }
    }

    /// <summary>True when an unexpired counter exists for the key (used to overlay degraded counters).</summary>
    public bool ContainsState(string key)
    {
        lock (_gate)
        {
            Sweep(NowMs());
            return _entries.ContainsKey(key);
        }
    }

    public Task<RateLimitDecision> HitAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default)
    {
        lock (_gate)
        {
            var nowMs = NowMs();
            Sweep(nowMs);
            if (_entries.TryGetValue(key, out var existing))
            {
                var (state, decision) = RateLimitMath.Apply(existing.State, nowMs, rule);
                _entries[key] = NewEntry(state, rule);
                return Task.FromResult(decision);
            }

            if (_entries.Count >= _maxEntries)
            {
                if (!_saturated)
                {
                    _saturated = true;
                    _logger.LogWarning(
                        "auth.rate_limit.memory_saturated store=local_memory capacity={Capacity} action=reject_new_keys",
                        _maxEntries);
                }

                return Task.FromResult(RateLimitDecision.Block(rule.Name, SaturationRetryAfterSeconds(rule)));
            }

            var (next, allowed) = RateLimitMath.Apply(null, nowMs, rule);
            _entries[key] = NewEntry(next, rule);
            return Task.FromResult(allowed);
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
            if (_entries.Count < _maxEntries)
            {
                _saturated = false;
            }
        }

        return Task.CompletedTask;
    }

    private long NowMs() => _time.GetUtcNow().ToUnixTimeMilliseconds();

    private Entry NewEntry(RateLimitCounterState state, RateLimitRule rule)
    {
        var windowEnd = state.WindowStartMs + (long)rule.Window.TotalMilliseconds;
        return new Entry(state, Math.Max(windowEnd, state.BlockedUntilMs));
    }

    private static int SaturationRetryAfterSeconds(RateLimitRule rule) =>
        Math.Clamp((int)Math.Ceiling(rule.InitialBlock.TotalSeconds), 1, 5);

    private void Sweep(long nowMs)
    {
        if (_entries.Count == 0)
        {
            _saturated = false;
            return;
        }

        List<string>? expired = null;
        foreach (var (key, entry) in _entries)
        {
            if (entry.ExpiresAtMs <= nowMs)
            {
                (expired ??= new List<string>()).Add(key);
            }
        }

        if (expired is not null)
        {
            foreach (var key in expired)
            {
                _entries.Remove(key);
            }
        }

        if (_entries.Count < _maxEntries)
        {
            _saturated = false;
        }
    }

    private sealed record Entry(RateLimitCounterState State, long ExpiresAtMs);
}
