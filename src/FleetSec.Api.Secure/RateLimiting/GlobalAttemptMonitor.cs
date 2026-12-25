using Microsoft.Extensions.Logging;

namespace FleetSec.Api.Secure.RateLimiting;

public sealed record GlobalAttemptSnapshot(long Count, int Limit, bool ThresholdExceeded, bool AlertRaised);

/// <summary>
/// Detection-only global login volume signal. It is a per-replica bounded local counter (no
/// shared counter item off which every request would serialize), never returns a block decision,
/// and only emits a structured metric/log warning once per window when the threshold is exceeded
/// so monitoring can alert without rejecting legitimate users.
/// </summary>
public sealed class GlobalAttemptMonitor
{
    private readonly object _gate = new();
    private readonly RateLimitRule _rule;
    private readonly ILogger _logger;
    private readonly TimeProvider _time;
    private long _windowStartMs;
    private long _count;
    private bool _alerted;

    public GlobalAttemptMonitor(RateLimitRule rule, ILogger logger, TimeProvider? timeProvider = null)
    {
        _rule = rule ?? throw new ArgumentNullException(nameof(rule));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
    }

    /// <summary>Records one login attempt for detection. Never rejects an attempt.</summary>
    public GlobalAttemptSnapshot Record()
    {
        lock (_gate)
        {
            var nowMs = _time.GetUtcNow().ToUnixTimeMilliseconds();
            var windowMs = (long)_rule.Window.TotalMilliseconds;
            if (_windowStartMs == 0 || nowMs - _windowStartMs >= windowMs)
            {
                _windowStartMs = nowMs;
                _count = 0;
                _alerted = false;
            }

            _count++;
            if (_count > _rule.Limit && !_alerted)
            {
                _alerted = true;
                _logger.LogWarning(
                    "auth.global_volume threshold_exceeded count={Count} limit={Limit} window_seconds={WindowSeconds} action=detect_only",
                    _count,
                    _rule.Limit,
                    (int)Math.Max(1, _rule.Window.TotalSeconds));
            }

            return new GlobalAttemptSnapshot(_count, _rule.Limit, _count > _rule.Limit, _alerted);
        }
    }

    public GlobalAttemptSnapshot Snapshot()
    {
        lock (_gate)
        {
            return new GlobalAttemptSnapshot(_count, _rule.Limit, _count > _rule.Limit, _alerted);
        }
    }
}
