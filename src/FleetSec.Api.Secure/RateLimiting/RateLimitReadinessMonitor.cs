using Microsoft.Extensions.Hosting;

namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// Performs the initial readiness check of Read/Write/Delete by calling each DynamoDB data
/// operation directly, then keeps a selective background recovery loop: while an operation is in
/// permanent failure, only the affected operations are rechecked, one at a time per operation and
/// replica, with the per-operation timeout, bounded exponential backoff and equal jitter. When all
/// permanent failures recover, the extra checks stop and the monitor waits for a new transition.
/// </summary>
public sealed class RateLimitReadinessMonitor : BackgroundService
{
    private static readonly TimeSpan MaxRecoveryDelay = TimeSpan.FromSeconds(30);

    private readonly IRateLimitStore _store;
    private readonly RateLimitOptions _options;
    private readonly TimeProvider _time;
    private readonly Func<double> _jitter;
    private readonly Dictionary<RateLimitDataOperation, int> _attempts = new();
    private readonly Dictionary<RateLimitDataOperation, DateTimeOffset> _nextDue = new();

    public RateLimitReadinessMonitor(
        IRateLimitStore store,
        RateLimitOptions options,
        TimeProvider? timeProvider = null,
        Func<double>? jitter = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _time = timeProvider ?? TimeProvider.System;
        _jitter = jitter ?? Random.Shared.NextDouble;
    }

    internal TimeSpan ComputeRecoveryDelay(int attempt)
    {
        var baseMs = Math.Max(1, _options.DynamoReadinessProbeInterval.TotalMilliseconds);
        var rawMs = Math.Min(MaxRecoveryDelay.TotalMilliseconds, baseMs * Math.Pow(2, Math.Max(0, attempt)));
        var jitterValue = Math.Clamp(_jitter(), 0.0, 1.0);
        // Equal jitter: keep a floor at half the bounded backoff and spread the rest.
        var half = rawMs / 2.0;
        return TimeSpan.FromMilliseconds(half + (half * jitterValue));
    }

    internal async Task RunInitialChecksAsync(CancellationToken cancellationToken = default)
    {
        if (_store is not DegradingRateLimitStore store || !store.SupportsOperationProbes)
        {
            return;
        }

        foreach (var operation in new[] { RateLimitDataOperation.Read, RateLimitDataOperation.Write, RateLimitDataOperation.Delete })
        {
            cancellationToken.ThrowIfCancellationRequested();
            await store.ProbeOperationAsync(operation, cancellationToken);
        }
    }

    internal async Task RunRecoveryPassAsync(CancellationToken cancellationToken = default)
    {
        if (_store is not DegradingRateLimitStore store || !store.SupportsOperationProbes)
        {
            return;
        }

        var permanent = store.GetPermanentOperations();
        foreach (var tracked in _nextDue.Keys.Where(key => !permanent.Contains(key)).ToList())
        {
            _attempts.Remove(tracked);
            _nextDue.Remove(tracked);
        }

        var now = _time.GetUtcNow();
        foreach (var operation in permanent)
        {
            if (!_nextDue.ContainsKey(operation))
            {
                _nextDue[operation] = now + ComputeRecoveryDelay(0);
            }
        }

        foreach (var operation in permanent.ToList())
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_nextDue[operation] > now)
            {
                continue;
            }

            await store.ProbeOperationAsync(operation, cancellationToken);
            if (store.IsPermanent(operation))
            {
                var attempt = _attempts.GetValueOrDefault(operation) + 1;
                _attempts[operation] = attempt;
                _nextDue[operation] = _time.GetUtcNow() + ComputeRecoveryDelay(attempt);
            }
            else
            {
                _attempts.Remove(operation);
                _nextDue.Remove(operation);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_store is not DegradingRateLimitStore store || !store.SupportsOperationProbes)
        {
            return;
        }

        try
        {
            await RunInitialChecksAsync(stoppingToken);

            while (!stoppingToken.IsCancellationRequested)
            {
                await RunRecoveryPassAsync(stoppingToken);
                var pending = store.GetPermanentOperations();
                if (pending.Count == 0)
                {
                    await store.WaitForPermanentSignalAsync(stoppingToken);
                    continue;
                }

                var now = _time.GetUtcNow();
                var nextDue = pending
                    .Select(operation => _nextDue.TryGetValue(operation, out var due) ? due : now)
                    .Min();
                var delay = nextDue - now;
                if (delay <= TimeSpan.Zero)
                {
                    continue;
                }

                await WaitForDelayOrSignalAsync(store, delay, stoppingToken);
            }
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    private async Task WaitForDelayOrSignalAsync(
        DegradingRateLimitStore store,
        TimeSpan delay,
        CancellationToken stoppingToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        var delayTask = Task.Delay(delay, _time, linked.Token);
        var signalTask = store.WaitForPermanentSignalAsync(linked.Token);
        await Task.WhenAny(delayTask, signalTask);
        linked.Cancel();
        try
        {
            await Task.WhenAll(delayTask, signalTask);
        }
        catch (OperationCanceledException)
        {
        }
    }
}
