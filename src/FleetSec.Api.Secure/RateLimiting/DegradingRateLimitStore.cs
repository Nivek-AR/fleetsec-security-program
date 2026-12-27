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
/// Readiness is tracked independently per DynamoDB data operation (read, write, delete) from the
/// exact call outcome and is never inferred from a composite operation or another operation's
/// success.
/// </summary>
public sealed class DegradingRateLimitStore : IRateLimitStore, IRateLimitReadinessProvider, IRateLimitOperationObserver, IDisposable
{
    internal const int ProbeTtlSeconds = 300;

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

    private sealed class OperationStatus
    {
        public RateLimitOperationHealth Health { get; set; } = RateLimitOperationHealth.Unknown;
        public RateLimitFailureReason Reason { get; set; } = RateLimitFailureReason.Unexpected;
        public long LastTicket { get; set; }
    }

    private readonly IRateLimitStore _primary;
    private readonly IRateLimitOperationSource? _operationSource;
    private readonly InMemoryRateLimitStore _fallback;
    private readonly RateLimitOptions _options;
    private readonly ILogger _logger;
    private readonly TimeProvider _time;
    private readonly object _gate = new();
    private readonly OperationStatus[] _operationStatuses =
    {
        new(), // Read
        new(), // Write
        new(), // Delete
    };
    private readonly SemaphoreSlim _permanentSignal = new(0, 1);
    private readonly string _probeKey;
    private readonly string _probeOwner;
    private CircuitState _state = CircuitState.Closed;
    private long _openUntilMs;
    private bool _probeInFlight;
    private bool _disposed;
    private long _nextTicket;

    public DegradingRateLimitStore(
        IRateLimitStore primary,
        InMemoryRateLimitStore fallback,
        RateLimitOptions options,
        ILogger logger,
        TimeProvider? timeProvider = null)
    {
        _primary = primary ?? throw new ArgumentNullException(nameof(primary));
        _operationSource = primary as IRateLimitOperationSource;
        _operationSource?.AttachOperationObserver(this);
        _fallback = fallback ?? throw new ArgumentNullException(nameof(fallback));
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _time = timeProvider ?? TimeProvider.System;
        _probeOwner = Guid.NewGuid().ToString("N");
        _probeKey = RateLimitProbeKeys.ForInstance(_probeOwner);
    }

    internal bool SupportsOperationProbes => _operationSource is not null;

    internal string ProbeKey => _probeKey;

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
            var anyTransient = false;
            for (var index = 0; index < _operationStatuses.Length; index++)
            {
                var health = _operationStatuses[index].Health;
                if (health == RateLimitOperationHealth.Unknown)
                {
                    return RateLimitReadiness.Starting();
                }

                if (health == RateLimitOperationHealth.Permanent)
                {
                    return RateLimitReadiness.NotReady();
                }

                if (health == RateLimitOperationHealth.Transient)
                {
                    anyTransient = true;
                }
            }

            return anyTransient ? RateLimitReadiness.Degraded() : RateLimitReadiness.Ready();
        }
    }

    long IRateLimitOperationObserver.BeginOperation(RateLimitDataOperation operation)
    {
        lock (_gate)
        {
            return ++_nextTicket;
        }
    }

    void IRateLimitOperationObserver.CompleteOperation(
        RateLimitDataOperation operation,
        long ticket,
        Exception? failure)
    {
        CompleteOperation(operation, ticket, failure);
    }

    internal List<RateLimitDataOperation> GetPermanentOperations()
    {
        var result = new List<RateLimitDataOperation>();
        lock (_gate)
        {
            for (var index = 0; index < _operationStatuses.Length; index++)
            {
                if (_operationStatuses[index].Health == RateLimitOperationHealth.Permanent)
                {
                    result.Add((RateLimitDataOperation)index);
                }
            }
        }

        return result;
    }

    internal bool IsPermanent(RateLimitDataOperation operation)
    {
        lock (_gate)
        {
            return _operationStatuses[(int)operation].Health == RateLimitOperationHealth.Permanent;
        }
    }

    internal Task WaitForPermanentSignalAsync(CancellationToken cancellationToken) =>
        _permanentSignal.WaitAsync(cancellationToken);

    internal async Task ProbeOperationAsync(RateLimitDataOperation operation, CancellationToken cancellationToken = default)
    {
        if (_operationSource is null)
        {
            return;
        }

        var ticket = ((IRateLimitOperationObserver)this).BeginOperation(operation);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(_options.DynamoOperationTimeout);
        try
        {
            switch (operation)
            {
                case RateLimitDataOperation.Read:
                    await _operationSource.ProbeReadAsync(_probeKey, timeoutCts.Token).WaitAsync(timeoutCts.Token);
                    break;
                case RateLimitDataOperation.Write:
                    var ttl = _time.GetUtcNow().ToUnixTimeSeconds() + ProbeTtlSeconds;
                    await _operationSource.ProbeWriteAsync(_probeKey, _probeOwner, ttl, timeoutCts.Token).WaitAsync(timeoutCts.Token);
                    break;
                case RateLimitDataOperation.Delete:
                    await _operationSource.ProbeDeleteAsync(_probeKey, _probeOwner, timeoutCts.Token).WaitAsync(timeoutCts.Token);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(operation));
            }

            CompleteOperation(operation, ticket, failure: null);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            CompleteOperation(operation, ticket, exception);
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

            CompleteProbe(success: false);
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
            return await HitWithOverlayAsync(key, rule, primaryResult.Value, cancellationToken);
        }

        if (primaryResult.Failure.Kind == RateLimitFailureKind.Permanent)
        {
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

            CompleteProbe(success: false);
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
            return await PeekWithOverlayAsync(key, rule, primaryResult.Value, cancellationToken);
        }

        if (primaryResult.Failure.Kind == RateLimitFailureKind.Permanent)
        {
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

            CompleteProbe(success: false);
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
            await _fallback.ResetAsync(key, cancellationToken);
            return;
        }

        if (primaryResult.Failure.Kind == RateLimitFailureKind.Permanent)
        {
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

        _operationSource?.AttachOperationObserver(null);
        _permanentSignal.Dispose();
        if (_primary is IDisposable disposable)
        {
            disposable.Dispose();
        }
    }

    private void CompleteOperation(RateLimitDataOperation operation, long ticket, Exception? failure)
    {
        OperationStatus? changed = null;
        RateLimitOperationHealth changedHealth = RateLimitOperationHealth.Unknown;
        RateLimitFailureReason changedReason = RateLimitFailureReason.Unexpected;
        var permanentTransition = false;

        lock (_gate)
        {
            var status = _operationStatuses[(int)operation];
            if (ticket <= status.LastTicket)
            {
                return;
            }

            status.LastTicket = ticket;

            if (failure is null)
            {
                if (status.Health != RateLimitOperationHealth.Healthy)
                {
                    status.Health = RateLimitOperationHealth.Healthy;
                    status.Reason = RateLimitFailureReason.Unexpected;
                    changed = status;
                    changedHealth = RateLimitOperationHealth.Healthy;
                    changedReason = RateLimitFailureReason.Unexpected;
                }
            }
            else if (status.Health != RateLimitOperationHealth.Permanent)
            {
                var classified = RateLimitFailureClassifier.Classify(failure);
                var nextHealth = classified.Kind == RateLimitFailureKind.Permanent
                    ? RateLimitOperationHealth.Permanent
                    : RateLimitOperationHealth.Transient;
                var changedState = status.Health != nextHealth
                    || (nextHealth == RateLimitOperationHealth.Transient && status.Reason != classified.Reason);
                if (changedState)
                {
                    if (nextHealth == RateLimitOperationHealth.Permanent)
                    {
                        permanentTransition = true;
                    }

                    status.Health = nextHealth;
                    status.Reason = classified.Reason;
                    changed = status;
                    changedHealth = nextHealth;
                    changedReason = classified.Reason;
                }
            }
        }

        if (changed is not null)
        {
            LogReadinessTransition(operation, changedHealth, changedReason);
        }

        if (permanentTransition)
        {
            SignalPermanent();
        }
    }

    private void LogReadinessTransition(
        RateLimitDataOperation operation,
        RateLimitOperationHealth health,
        RateLimitFailureReason reason)
    {
        var operationText = operation switch
        {
            RateLimitDataOperation.Read => "read",
            RateLimitDataOperation.Write => "write",
            RateLimitDataOperation.Delete => "delete",
            _ => "unknown",
        };
        var stateText = health switch
        {
            RateLimitOperationHealth.Healthy => "healthy",
            RateLimitOperationHealth.Transient => "transient",
            RateLimitOperationHealth.Permanent => "permanent",
            _ => "unknown",
        };
        var reasonText = health == RateLimitOperationHealth.Healthy ? "none" : ReasonText(reason);
        if (health == RateLimitOperationHealth.Permanent)
        {
            _logger.LogError(
                "auth.rate_limit.readiness operation={Operation} state={State} reason={Reason}",
                operationText,
                stateText,
                reasonText);
        }
        else if (health == RateLimitOperationHealth.Transient)
        {
            _logger.LogWarning(
                "auth.rate_limit.readiness operation={Operation} state={State} reason={Reason}",
                operationText,
                stateText,
                reasonText);
        }
        else
        {
            _logger.LogInformation(
                "auth.rate_limit.readiness operation={Operation} state={State} reason={Reason}",
                operationText,
                stateText,
                reasonText);
        }
    }

    private void SignalPermanent()
    {
        try
        {
            _permanentSignal.Release();
        }
        catch (SemaphoreFullException)
        {
            // One pending wake-up is enough; the monitor re-reads all permanent operations.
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
            CompleteProbe(success: false);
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
        }

        if (changed)
        {
            _logger.LogWarning(
                "auth.rate_limit.degraded store=dynamodb fallback=local_memory reason={Reason} action=degrade",
                ReasonText(reason));
        }
    }

    private void CompleteProbe(bool success)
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
            }
            else
            {
                _openUntilMs = NowMs() + (long)_options.BreakerOpenDuration.TotalMilliseconds;
            }
        }

        if (recovered)
        {
            _logger.LogInformation(
                "auth.rate_limit.recovered store=dynamodb fallback=local_memory action=recover");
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
