using System.Runtime.ExceptionServices;
using Microsoft.Extensions.Logging;

namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// Controlled degradation decorator over a shared store (DynamoDB) and a bounded local memory
/// fallback. Transient failures open a circuit, log one degradation event per state change and
/// serve the same rate-limit layers from the bounded local store; while the circuit is open no
/// primary call is made and a single controlled probe checks recovery after the cooldown.
/// Permanent configuration/permission errors stay visible (rethrow to the caller) and never
/// masquerade as a degradation. Counters created in the fallback during an outage are overlaid
/// on top of the recovered primary store until they expire or are explicitly reset.
/// </summary>
public sealed class DegradingRateLimitStore : IRateLimitStore, IRateLimitReadinessProvider, IDisposable
{
    private enum CircuitState
    {
        Closed,
        Open,
    }

    private enum Route
    {
        Primary,
        Probe,
        Fallback,
    }

    private readonly IRateLimitStore _primary;
    private readonly InMemoryRateLimitStore _fallback;
    private readonly RateLimitOptions _options;
    private readonly ILogger _logger;
    private readonly TimeProvider _time;
    private readonly object _gate = new();
    private CircuitState _state = CircuitState.Closed;
    private long _openUntilMs;
    private bool _probeInFlight;
    private bool _disposed;
    private bool _permanentlyNotReady;
    private RateLimitReadiness _readiness = RateLimitReadiness.Starting();

    public DegradingRateLimitStore(
        IRateLimitStore primary,
        InMemoryRateLimitStore fallback,
        RateLimitOptions options,
        ILogger logger,
        TimeProvider? timeProvider = null)
    {
        _primary = primary ?? throw new ArgumentNullException(nameof(primary));
        _fallback = fallback ?? throw new ArgumentNullException(nameof(fallback));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
    }

    public bool IsDegraded
    {
        get
        {
            lock (_gate)
            {
                return _state == CircuitState.Open;
            }
        }
    }

    public RateLimitReadiness GetReadiness()
    {
        lock (_gate)
        {
            return _readiness;
        }
    }

    public async Task<RateLimitDecision> HitAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default)
    {
        var route = AcquireRoute();
        if (route == Route.Fallback)
        {
            return await _fallback.HitAsync(key, rule, cancellationToken);
        }

        if (route == Route.Probe)
        {
            var probe = await RunProbeAsync(token => _primary.HitAsync(key, rule, token), cancellationToken);
            if (probe.Success)
            {
                CompleteProbe(success: true);
                return await HitWithOverlayAsync(key, rule, probe.Value, cancellationToken);
            }

            CompleteProbe(success: false, probe.Failure.Kind, probe.Failure.Reason);
            if (probe.Failure.Kind == RateLimitFailureKind.Permanent)
            {
                LogPermanentFailure(probe.Failure);
                Rethrow(probe.Exception!);
            }

            return await _fallback.HitAsync(key, rule, cancellationToken);
        }

        var primaryResult = await TryPrimaryAsync(token => _primary.HitAsync(key, rule, token), cancellationToken);
        if (primaryResult.Success)
        {
            MarkReady();
            return await HitWithOverlayAsync(key, rule, primaryResult.Value, cancellationToken);
        }

        if (primaryResult.Failure.Kind == RateLimitFailureKind.Permanent)
        {
            MarkNotReady(primaryResult.Failure.Reason);
            LogPermanentFailure(primaryResult.Failure);
            Rethrow(primaryResult.Exception!);
        }

        OpenCircuit(primaryResult.Failure.Reason);
        return await _fallback.HitAsync(key, rule, cancellationToken);
    }

    public async Task<RateLimitDecision> PeekAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default)
    {
        var route = AcquireRoute();
        if (route == Route.Fallback)
        {
            return await _fallback.PeekAsync(key, rule, cancellationToken);
        }

        if (route == Route.Probe)
        {
            var probe = await RunProbeAsync(token => _primary.PeekAsync(key, rule, token), cancellationToken);
            if (probe.Success)
            {
                CompleteProbe(success: true);
                return await PeekWithOverlayAsync(key, rule, probe.Value, cancellationToken);
            }

            CompleteProbe(success: false, probe.Failure.Kind, probe.Failure.Reason);
            if (probe.Failure.Kind == RateLimitFailureKind.Permanent)
            {
                LogPermanentFailure(probe.Failure);
                Rethrow(probe.Exception!);
            }

            return await _fallback.PeekAsync(key, rule, cancellationToken);
        }

        var primaryResult = await TryPrimaryAsync(token => _primary.PeekAsync(key, rule, token), cancellationToken);
        if (primaryResult.Success)
        {
            MarkReady();
            return await PeekWithOverlayAsync(key, rule, primaryResult.Value, cancellationToken);
        }

        if (primaryResult.Failure.Kind == RateLimitFailureKind.Permanent)
        {
            MarkNotReady(primaryResult.Failure.Reason);
            LogPermanentFailure(primaryResult.Failure);
            Rethrow(primaryResult.Exception!);
        }

        OpenCircuit(primaryResult.Failure.Reason);
        return await _fallback.PeekAsync(key, rule, cancellationToken);
    }

    public async Task ResetAsync(string key, CancellationToken cancellationToken = default)
    {
        var route = AcquireRoute();
        if (route == Route.Fallback)
        {
            await _fallback.ResetAsync(key, cancellationToken);
            return;
        }

        if (route == Route.Probe)
        {
            var probe = await RunProbeAsync(
                async token =>
                {
                    await _primary.ResetAsync(key, token);
                    return true;
                },
                cancellationToken);
            if (probe.Success)
            {
                CompleteProbe(success: true);
                await _fallback.ResetAsync(key, cancellationToken);
                return;
            }

            CompleteProbe(success: false, probe.Failure.Kind, probe.Failure.Reason);
            if (probe.Failure.Kind == RateLimitFailureKind.Permanent)
            {
                LogPermanentFailure(probe.Failure);
                Rethrow(probe.Exception!);
            }

            await _fallback.ResetAsync(key, cancellationToken);
            return;
        }

        var primaryResult = await TryPrimaryAsync(
            async token =>
            {
                await _primary.ResetAsync(key, token);
                return true;
            },
            cancellationToken);
        if (primaryResult.Success)
        {
            MarkReady();
            await _fallback.ResetAsync(key, cancellationToken);
            return;
        }

        if (primaryResult.Failure.Kind == RateLimitFailureKind.Permanent)
        {
            MarkNotReady(primaryResult.Failure.Reason);
            LogPermanentFailure(primaryResult.Failure);
            Rethrow(primaryResult.Exception!);
        }

        OpenCircuit(primaryResult.Failure.Reason);
        await _fallback.ResetAsync(key, cancellationToken);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        if (_primary is IDisposable disposable)
        {
            disposable.Dispose();
        }
    }

    private Route AcquireRoute()
    {
        lock (_gate)
        {
            if (_state == CircuitState.Closed)
            {
                return Route.Primary;
            }

            if (!_probeInFlight && NowMs() >= _openUntilMs)
            {
                _probeInFlight = true;
                return Route.Probe;
            }

            return Route.Fallback;
        }
    }

    private async Task<PrimaryAttempt<T>> RunProbeAsync<T>(
        Func<CancellationToken, Task<T>> operation,
        CancellationToken callerCancellation)
    {
        try
        {
            return await TryPrimaryAsync(operation, callerCancellation);
        }
        catch
        {
            // Caller cancellation must not leave the single probe slot stuck.
            CompleteProbe(success: false, failureKind: null, failureReason: null);
            throw;
        }
    }

    private async Task<PrimaryAttempt<T>> TryPrimaryAsync<T>(
        Func<CancellationToken, Task<T>> operation,
        CancellationToken callerCancellation)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(callerCancellation);
        timeoutCts.CancelAfter(_options.DynamoOperationTimeout);
        try
        {
            var value = await operation(timeoutCts.Token).WaitAsync(timeoutCts.Token);
            return PrimaryAttempt<T>.Ok(value);
        }
        catch (OperationCanceledException) when (callerCancellation.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            return PrimaryAttempt<T>.Failed(RateLimitFailureClassifier.Classify(exception), exception);
        }
    }

    private async Task<RateLimitDecision> HitWithOverlayAsync(
        string key,
        RateLimitRule rule,
        RateLimitDecision primaryDecision,
        CancellationToken cancellationToken)
    {
        if (!_fallback.ContainsState(key))
        {
            return primaryDecision;
        }

        var local = await _fallback.HitAsync(key, rule, cancellationToken);
        return Stricter(primaryDecision, local);
    }

    private async Task<RateLimitDecision> PeekWithOverlayAsync(
        string key,
        RateLimitRule rule,
        RateLimitDecision primaryDecision,
        CancellationToken cancellationToken)
    {
        if (!_fallback.ContainsState(key))
        {
            return primaryDecision;
        }

        var local = await _fallback.PeekAsync(key, rule, cancellationToken);
        return Stricter(primaryDecision, local);
    }

    private static RateLimitDecision Stricter(RateLimitDecision primary, RateLimitDecision local)
    {
        if (primary.Allowed && local.Allowed)
        {
            return primary;
        }

        if (!primary.Allowed && !local.Allowed)
        {
            return primary.RetryAfterSeconds >= local.RetryAfterSeconds ? primary : local;
        }

        return !primary.Allowed ? primary : local;
    }

    private void OpenCircuit(RateLimitFailureReason reason)
    {
        var changed = false;
        lock (_gate)
        {
            if (_state == CircuitState.Closed)
            {
                _state = CircuitState.Open;
                changed = true;
            }

            _openUntilMs = NowMs() + (long)_options.BreakerOpenDuration.TotalMilliseconds;
            _probeInFlight = false;
            if (!_permanentlyNotReady)
            {
                _readiness = RateLimitReadiness.Degraded(ReasonText(reason));
            }
        }

        if (changed)
        {
            _logger.LogWarning(
                "auth.rate_limit.degraded store=dynamodb fallback=local_memory reason={Reason} action=degrade",
                ReasonText(reason));
        }
    }

    private void CompleteProbe(bool success, RateLimitFailureKind? failureKind = null, RateLimitFailureReason? failureReason = null)
    {
        var recovered = false;
        lock (_gate)
        {
            _probeInFlight = false;
            if (success)
            {
                if (_state == CircuitState.Open)
                {
                    _state = CircuitState.Closed;
                    recovered = true;
                }

                _openUntilMs = 0;
                _permanentlyNotReady = false;
                _readiness = RateLimitReadiness.Ready();
            }
            else
            {
                _openUntilMs = NowMs() + (long)_options.BreakerOpenDuration.TotalMilliseconds;
                if (failureKind == RateLimitFailureKind.Permanent)
                {
                    _permanentlyNotReady = true;
                    _readiness = RateLimitReadiness.NotReady(ReasonText(failureReason ?? RateLimitFailureReason.Unexpected));
                }
                else if (failureReason is not null && !_permanentlyNotReady)
                {
                    _readiness = RateLimitReadiness.Degraded(ReasonText(failureReason ?? RateLimitFailureReason.Unavailable));
                }
            }
        }

        if (recovered)
        {
            _logger.LogInformation(
                "auth.rate_limit.recovered store=dynamodb fallback=local_memory action=recover");
        }
    }

    private void MarkReady()
    {
        lock (_gate)
        {
            _permanentlyNotReady = false;
            _readiness = RateLimitReadiness.Ready();
        }
    }

    private void MarkNotReady(RateLimitFailureReason reason)
    {
        lock (_gate)
        {
            _permanentlyNotReady = true;
            _readiness = RateLimitReadiness.NotReady(ReasonText(reason));
        }
    }

    private void LogPermanentFailure(RateLimitStoreFailure failure)
    {
        _logger.LogError(
            "auth.rate_limit.store_error store=dynamodb kind=permanent reason={Reason} action=fail_closed",
            ReasonText(failure.Reason));
    }

    private static void Rethrow(Exception exception)
    {
        ExceptionDispatchInfo.Capture(exception).Throw();
        throw new InvalidOperationException("unreachable");
    }

    private static string ReasonText(RateLimitFailureReason reason) => reason switch
    {
        RateLimitFailureReason.Unavailable => "unavailable",
        RateLimitFailureReason.Timeout => "timeout",
        RateLimitFailureReason.Throttled => "throttled",
        RateLimitFailureReason.AccessDenied => "access_denied",
        RateLimitFailureReason.Configuration => "configuration",
        _ => "unexpected",
    };

    private long NowMs() => _time.GetUtcNow().ToUnixTimeMilliseconds();

    private sealed record PrimaryAttempt<T>(bool Success, T Value, RateLimitStoreFailure Failure, Exception? Exception)
    {
        public static PrimaryAttempt<T> Ok(T value) => new(true, value, default, null);
        public static PrimaryAttempt<T> Failed(RateLimitStoreFailure failure, Exception exception) => new(false, default!, failure, exception);
    }
}
