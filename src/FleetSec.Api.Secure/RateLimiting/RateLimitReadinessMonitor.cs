using Microsoft.Extensions.Hosting;

namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// Periodically evaluates the rate-limit store readiness through the same public store interface.
/// The probe is a read-only Peek on a reserved key (GetItem permission only), uses the store's
/// configured timeout budget, and never runs on the request path. Transient failures leave the
/// application ready in degraded mode; permanent configuration/permission failures mark it not
/// ready and are re-evaluated automatically so the store becomes ready again without a restart.
/// </summary>
public sealed class RateLimitReadinessMonitor : BackgroundService
{
    internal const string ProbeKey = "readiness:probe";

    private readonly IRateLimitStore _store;
    private readonly RateLimitOptions _options;
    private readonly TimeProvider _time;
    private readonly TimeSpan _interval;

    public RateLimitReadinessMonitor(
        IRateLimitStore store,
        RateLimitOptions options,
        TimeProvider? timeProvider = null,
        TimeSpan? interval = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _time = timeProvider ?? TimeProvider.System;
        _interval = interval ?? TimeSpan.FromSeconds(2);
    }

    public async Task ProbeOnceAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            await _store.PeekAsync(ProbeKey, _options.Ip, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception)
        {
            // Permanent failures are classified, logged and reflected in readiness by the store.
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (_store is not DegradingRateLimitStore)
        {
            return;
        }

        while (!stoppingToken.IsCancellationRequested)
        {
            await ProbeOnceAsync(stoppingToken);
            try
            {
                await Task.Delay(_interval, _time, stoppingToken);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }
}
