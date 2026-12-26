using System.Net;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using Amazon.Runtime;
using FleetSec.Api.Secure.RateLimiting;
using Microsoft.Extensions.Logging;

namespace FleetSec.Api.Secure.Tests;

public class RateLimitResilienceTests
{
    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan delta) => _now += delta;
    }

    private sealed class RecordingLogger : ILogger
    {
        private readonly object _gate = new();
        public List<string> Messages { get; } = new();

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            lock (_gate)
            {
                Messages.Add(formatter(state, exception));
            }
        }
    }

    private sealed class FakeStore : IRateLimitStore
    {
        private int _hitCalls;
        private int _peekCalls;
        private int _resetCalls;

        public int HitCalls => Volatile.Read(ref _hitCalls);
        public int PeekCalls => Volatile.Read(ref _peekCalls);
        public int ResetCalls => Volatile.Read(ref _resetCalls);

        public Func<string, RateLimitRule, CancellationToken, Task<RateLimitDecision>>? HitHandler { get; set; }
        public Func<string, RateLimitRule, CancellationToken, Task<RateLimitDecision>>? PeekHandler { get; set; }
        public Func<string, CancellationToken, Task>? ResetHandler { get; set; }

        public Task<RateLimitDecision> HitAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _hitCalls);
            return HitHandler is null
                ? Task.FromResult(RateLimitDecision.Allow(rule.Name))
                : HitHandler(key, rule, cancellationToken);
        }

        public Task<RateLimitDecision> PeekAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _peekCalls);
            return PeekHandler is null
                ? Task.FromResult(RateLimitDecision.Allow(rule.Name))
                : PeekHandler(key, rule, cancellationToken);
        }

        public Task ResetAsync(string key, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _resetCalls);
            return ResetHandler is null ? Task.CompletedTask : ResetHandler(key, cancellationToken);
        }
    }

    private static RateLimitRule Rule(
        string name = "account",
        int limit = 2,
        int windowSeconds = 60,
        int initialBlockSeconds = 5,
        int maxBlockSeconds = 20) =>
        new(name, RateLimitScope.Account, limit, TimeSpan.FromSeconds(windowSeconds),
            TimeSpan.FromSeconds(initialBlockSeconds), TimeSpan.FromSeconds(maxBlockSeconds));

    private static RateLimitOptions Options(
        int maxEntries = 100,
        int timeoutMs = 2000,
        int breakerSeconds = 30) =>
        new(
            Rule("ip", 1000),
            Rule("ip_account", 1000),
            Rule("account", 2),
            Rule("global_detect", 1000),
            "dynamodb",
            maxEntries)
        {
            DynamoOperationTimeout = TimeSpan.FromMilliseconds(timeoutMs),
            BreakerOpenDuration = TimeSpan.FromSeconds(breakerSeconds),
            DynamoMaxRetries = 0,
        };

    private static int CountEvents(IEnumerable<string> messages, string marker) =>
        messages.Count(message => message.Contains(marker, StringComparison.Ordinal));

    private static async Task AssertTransientOpensDegradation(
        Exception exception,
        RateLimitFailureReason expectedReason,
        string expectedReasonText)
    {
        var failure = RateLimitFailureClassifier.Classify(exception);
        Assert.Equal(new RateLimitStoreFailure(RateLimitFailureKind.Transient, expectedReason), failure);

        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var primary = new FakeStore { HitHandler = (_, _, _) => Task.FromException<RateLimitDecision>(exception) };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(), logger, time);

        var decision = await store.HitAsync("acct:k", Rule());

        Assert.True(decision.Allowed);
        Assert.Equal(1, primary.HitCalls);
        Assert.Equal(1, fallback.Count);
        Assert.True(store.IsDegraded);
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
        Assert.Contains(logger.Messages, message => message.Contains($"reason={expectedReasonText}", StringComparison.Ordinal));
    }

    private static async Task AssertPermanentFailsClosed(Exception exception, RateLimitFailureReason expectedReason)
    {
        var failure = RateLimitFailureClassifier.Classify(exception);
        Assert.Equal(new RateLimitStoreFailure(RateLimitFailureKind.Permanent, expectedReason), failure);

        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var primary = new FakeStore { HitHandler = (_, _, _) => Task.FromException<RateLimitDecision>(exception) };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(), logger, time);

        var thrown = await Assert.ThrowsAsync(exception.GetType(), () => store.HitAsync("acct:k", Rule()));

        Assert.Same(exception, thrown);
        Assert.Equal(1, primary.HitCalls);
        Assert.Equal(0, fallback.Count);
        Assert.False(store.IsDegraded);
        Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
        Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.store_error"));
        Assert.Contains(logger.Messages, message => message.Contains("kind=permanent", StringComparison.Ordinal));
        Assert.Contains(logger.Messages, message => message.Contains("action=fail_closed", StringComparison.Ordinal));
        var reasonText = expectedReason == RateLimitFailureReason.AccessDenied ? "access_denied" : "configuration";
        Assert.Contains(logger.Messages, message => message.Contains($"reason={reasonText}", StringComparison.Ordinal));
    }

    [Fact]
    public void Transient_failures_are_classified_as_unavailable_timeout_or_throttled()
    {
        var network = RateLimitFailureClassifier.Classify(new HttpRequestException("connection refused"));
        Assert.Equal(RateLimitFailureKind.Transient, network.Kind);
        Assert.Equal(RateLimitFailureReason.Unavailable, network.Reason);

        var timeout = RateLimitFailureClassifier.Classify(new TaskCanceledException("timed out"));
        Assert.Equal(RateLimitFailureKind.Transient, timeout.Kind);
        Assert.Equal(RateLimitFailureReason.Timeout, timeout.Reason);

        var socket = RateLimitFailureClassifier.Classify(new System.Net.Sockets.SocketException());
        Assert.Equal(RateLimitFailureKind.Transient, socket.Kind);
        Assert.Equal(RateLimitFailureReason.Unavailable, socket.Reason);

        var throttled = RateLimitFailureClassifier.Classify(new AmazonDynamoDBException("slow down")
        {
            ErrorCode = "ProvisionedThroughputExceededException",
            StatusCode = HttpStatusCode.BadRequest,
        });
        Assert.Equal(RateLimitFailureKind.Transient, throttled.Kind);
        Assert.Equal(RateLimitFailureReason.Throttled, throttled.Reason);

        var unavailable = RateLimitFailureClassifier.Classify(new AmazonDynamoDBException("unavailable")
        {
            ErrorCode = "ServiceUnavailable",
            StatusCode = HttpStatusCode.ServiceUnavailable,
        });
        Assert.Equal(RateLimitFailureKind.Transient, unavailable.Kind);
        Assert.Equal(RateLimitFailureReason.Unavailable, unavailable.Reason);
    }

    [Fact]
    public void Permanent_permission_and_configuration_errors_are_not_classified_as_outages()
    {
        var denied = RateLimitFailureClassifier.Classify(new AmazonDynamoDBException("denied")
        {
            ErrorCode = "AccessDeniedException",
            StatusCode = HttpStatusCode.Forbidden,
        });
        Assert.Equal(RateLimitFailureKind.Permanent, denied.Kind);
        Assert.Equal(RateLimitFailureReason.AccessDenied, denied.Reason);

        var invalid = RateLimitFailureClassifier.Classify(new AmazonDynamoDBException("invalid")
        {
            ErrorCode = "ValidationException",
            StatusCode = HttpStatusCode.BadRequest,
        });
        Assert.Equal(RateLimitFailureKind.Permanent, invalid.Kind);
        Assert.Equal(RateLimitFailureReason.Configuration, invalid.Reason);

        var config = RateLimitFailureClassifier.Classify(new ArgumentException("bad endpoint"));
        Assert.Equal(RateLimitFailureKind.Permanent, config.Kind);
        Assert.Equal(RateLimitFailureReason.Configuration, config.Reason);
    }

    [Fact]
    public async Task Circuit_opens_once_on_transient_failure_and_uses_local_store_without_calling_primary()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var primary = new FakeStore { HitHandler = (_, _, _) => throw new HttpRequestException("dynamo down") };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(), logger, time);
        var rule = Rule(limit: 2);

        var decisions = new List<RateLimitDecision>();
        for (var i = 0; i < 4; i++)
        {
            decisions.Add(await store.HitAsync("acct:key", rule));
        }

        Assert.Equal(1, primary.HitCalls);
        Assert.Equal(new[] { true, true, false, false }, decisions.Select(decision => decision.Allowed));
        Assert.True(store.IsDegraded);
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
        Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
        Assert.Contains(logger.Messages, message => message.Contains("reason=unavailable", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Open_circuit_routes_peek_and_reset_to_local_store_without_touching_primary()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var primary = new FakeStore { HitHandler = (_, _, _) => throw new HttpRequestException("down") };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(), logger, time);
        var rule = Rule(limit: 1);

        Assert.True((await store.HitAsync("acct:k", rule)).Allowed);
        Assert.False((await store.HitAsync("acct:k", rule)).Allowed);
        Assert.False((await store.PeekAsync("acct:k", rule)).Allowed);
        Assert.Equal(1, primary.HitCalls);
        Assert.Equal(0, primary.PeekCalls);

        await store.ResetAsync("acct:k");
        Assert.True((await store.PeekAsync("acct:k", rule)).Allowed);
        Assert.Equal(0, primary.ResetCalls);
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
    }

    [Fact]
    public async Task Recovery_probe_is_controlled_and_emits_single_recovery_event()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var healthy = false;
        var primary = new FakeStore
        {
            HitHandler = (_, rule, _) => healthy
                ? Task.FromResult(RateLimitDecision.Allow(rule.Name))
                : throw new HttpRequestException("down"),
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(breakerSeconds: 30), logger, time);

        Assert.True((await store.HitAsync("acct:a", Rule())).Allowed);
        Assert.Equal(1, primary.HitCalls);
        time.Advance(TimeSpan.FromSeconds(10));
        Assert.True((await store.HitAsync("acct:a", Rule())).Allowed);
        Assert.Equal(1, primary.HitCalls); // still open, no primary traffic per request

        healthy = true;
        time.Advance(TimeSpan.FromSeconds(25));
        Assert.True((await store.HitAsync("acct:b", Rule())).Allowed);
        Assert.Equal(2, primary.HitCalls);
        Assert.False(store.IsDegraded);
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.recovered"));

        Assert.True((await store.HitAsync("acct:c", Rule())).Allowed);
        Assert.Equal(3, primary.HitCalls);
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
    }

    [Fact]
    public async Task Only_one_probe_hits_primary_while_concurrent_requests_use_local_store()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var probeStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseProbe = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var calls = 0;
        var primary = new FakeStore
        {
            HitHandler = async (_, rule, _) =>
            {
                var call = Interlocked.Increment(ref calls);
                if (call == 1)
                {
                    throw new HttpRequestException("down");
                }

                probeStarted.TrySetResult(true);
                await releaseProbe.Task;
                return RateLimitDecision.Allow(rule.Name);
            },
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(breakerSeconds: 30), logger, time);

        Assert.True((await store.HitAsync("acct:a", Rule())).Allowed);
        Assert.Equal(1, Volatile.Read(ref calls));

        time.Advance(TimeSpan.FromSeconds(31));
        var probeTask = store.HitAsync("acct:probe", Rule());
        await probeStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var other = await store.HitAsync("acct:other", Rule());
        Assert.True(other.Allowed);
        Assert.Equal(2, Volatile.Read(ref calls)); // only the single probe called primary

        releaseProbe.TrySetResult(true);
        Assert.True((await probeTask).Allowed);
        Assert.False(store.IsDegraded);
    }

    [Fact]
    public async Task Canceled_probe_releases_the_single_probe_slot_without_false_recovery()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var calls = 0;
        using var cancellation = new CancellationTokenSource();
        var primary = new FakeStore
        {
            HitHandler = (_, rule, cancellationToken) =>
            {
                var call = Interlocked.Increment(ref calls);
                if (call == 1)
                {
                    throw new HttpRequestException("down");
                }

                if (call == 2)
                {
                    cancellation.Cancel();
                    return Task.FromException<RateLimitDecision>(new OperationCanceledException(cancellationToken));
                }

                return Task.FromResult(RateLimitDecision.Allow(rule.Name));
            },
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(breakerSeconds: 30), logger, time);

        Assert.True((await store.HitAsync("acct:a", Rule())).Allowed);
        time.Advance(TimeSpan.FromSeconds(31));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            store.HitAsync("acct:b", Rule(), cancellation.Token));

        Assert.True(store.IsDegraded);
        Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
        time.Advance(TimeSpan.FromSeconds(31));
        Assert.True((await store.HitAsync("acct:c", Rule())).Allowed);
        Assert.False(store.IsDegraded);
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
    }

    [Fact]
    public async Task Counters_generated_during_degradation_are_kept_until_expiry_after_recovery()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var healthy = false;
        var primary = new FakeStore
        {
            HitHandler = (_, rule, _) => healthy
                ? Task.FromResult(RateLimitDecision.Allow(rule.Name))
                : throw new HttpRequestException("down"),
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(breakerSeconds: 30), logger, time);
        var rule = Rule(limit: 2, windowSeconds: 60, initialBlockSeconds: 5, maxBlockSeconds: 20);

        Assert.True((await store.HitAsync("acct:victim", rule)).Allowed);
        Assert.True((await store.HitAsync("acct:victim", rule)).Allowed);
        Assert.Equal(1, primary.HitCalls);

        healthy = true;
        time.Advance(TimeSpan.FromSeconds(31));
        var afterRecovery = await store.HitAsync("acct:victim", rule);
        Assert.False(afterRecovery.Allowed);
        Assert.Equal(2, primary.HitCalls);
        Assert.True(fallback.ContainsState("acct:victim"));

        // The local counter (and its block) expires naturally; then primary is the only source again.
        time.Advance(TimeSpan.FromSeconds(100));
        var afterExpiry = await store.HitAsync("acct:victim", rule);
        Assert.True(afterExpiry.Allowed);
        Assert.Equal(3, primary.HitCalls);
        Assert.False(fallback.ContainsState("acct:victim"));
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
    }

    [Fact]
    public async Task Permanent_errors_are_visible_and_do_not_open_fallback_circuit()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var primary = new FakeStore
        {
            HitHandler = (_, _, _) => throw new AmazonDynamoDBException("denied")
            {
                ErrorCode = "AccessDeniedException",
                StatusCode = HttpStatusCode.Forbidden,
            },
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(), logger, time);

        await Assert.ThrowsAsync<AmazonDynamoDBException>(() => store.HitAsync("acct:k", Rule()));
        await Assert.ThrowsAsync<AmazonDynamoDBException>(() => store.HitAsync("acct:k", Rule()));

        Assert.Equal(2, primary.HitCalls);
        Assert.Equal(0, fallback.Count);
        Assert.False(store.IsDegraded);
        Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
        Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
        Assert.True(CountEvents(logger.Messages, "auth.rate_limit.store_error") >= 2);
        Assert.Contains(logger.Messages, message => message.Contains("kind=permanent", StringComparison.Ordinal));
        Assert.Contains(logger.Messages, message => message.Contains("action=fail_closed", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Permission_and_configuration_errors_with_wrapped_transport_failures_stay_permanent_and_fail_closed()
    {
        var deniedWithNetwork = new AmazonDynamoDBException("denied", new IOException("disk failure"))
        {
            ErrorCode = "AccessDeniedException",
            StatusCode = HttpStatusCode.Forbidden,
        };
        var deniedWithTimeout = new AmazonDynamoDBException("denied", new TimeoutException("timed out"))
        {
            ErrorCode = "AccessDeniedException",
            StatusCode = HttpStatusCode.Forbidden,
        };
        var unauthorizedWithNetwork = new AmazonDynamoDBException("unauthorized", new HttpRequestException("network down"))
        {
            ErrorCode = "UnrecognizedClientException",
            StatusCode = HttpStatusCode.Unauthorized,
        };
        var validationWithNetwork = new AmazonDynamoDBException("invalid", new IOException("disk failure"))
        {
            ErrorCode = "ValidationException",
            StatusCode = HttpStatusCode.BadRequest,
        };

        Assert.Equal(
            new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.AccessDenied),
            RateLimitFailureClassifier.Classify(deniedWithNetwork));
        Assert.Equal(
            new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.AccessDenied),
            RateLimitFailureClassifier.Classify(deniedWithTimeout));
        Assert.Equal(
            new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.AccessDenied),
            RateLimitFailureClassifier.Classify(unauthorizedWithNetwork));
        Assert.Equal(
            new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.Configuration),
            RateLimitFailureClassifier.Classify(validationWithNetwork));

        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var primary = new FakeStore
        {
            HitHandler = (_, _, _) => throw new AmazonDynamoDBException("denied", new IOException("disk failure"))
            {
                ErrorCode = "AccessDeniedException",
                StatusCode = HttpStatusCode.Forbidden,
            },
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(), logger, time);

        await Assert.ThrowsAsync<AmazonDynamoDBException>(() => store.HitAsync("acct:k", Rule()));

        Assert.Equal(1, primary.HitCalls);
        Assert.Equal(0, fallback.Count);
        Assert.False(store.IsDegraded);
        Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
        Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.store_error"));
        Assert.Contains(logger.Messages, message => message.Contains("kind=permanent", StringComparison.Ordinal));
        Assert.Contains(logger.Messages, message => message.Contains("action=fail_closed", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Wrapped_aws_service_network_and_timeout_errors_open_degradation()
    {
        await AssertTransientOpensDegradation(
            new AmazonDynamoDBException("network wrapper", new HttpRequestException("connection refused")),
            RateLimitFailureReason.Unavailable,
            "unavailable");
        await AssertTransientOpensDegradation(
            new AmazonServiceException("timeout wrapper", new TimeoutException("timed out")),
            RateLimitFailureReason.Timeout,
            "timeout");
        await AssertTransientOpensDegradation(
            new InternalServerErrorException("network inside service error", new System.Net.Sockets.SocketException()),
            RateLimitFailureReason.Unavailable,
            "unavailable");
    }

    [Fact]
    public async Task Aggregate_exception_with_transient_inner_opens_degradation()
    {
        await AssertTransientOpensDegradation(
            new AggregateException(new HttpRequestException("network")),
            RateLimitFailureReason.Unavailable,
            "unavailable");
        await AssertTransientOpensDegradation(
            new AggregateException(new AmazonClientException("sdk timeout", new TaskCanceledException("timeout"))),
            RateLimitFailureReason.Timeout,
            "timeout");
    }

    [Fact]
    public async Task Aws_access_denied_with_or_without_wrapped_error_fails_closed_without_local_memory()
    {
        var cases = new Exception[]
        {
            new AmazonDynamoDBException("unauthorized")
            {
                ErrorCode = "UnrecognizedClientException",
                StatusCode = HttpStatusCode.Unauthorized,
            },
            new AmazonDynamoDBException("unauthorized", new HttpRequestException("network"))
            {
                ErrorCode = "UnrecognizedClientException",
                StatusCode = HttpStatusCode.Unauthorized,
            },
            new AmazonDynamoDBException("denied")
            {
                ErrorCode = "AccessDeniedException",
                StatusCode = HttpStatusCode.Forbidden,
            },
            new AmazonDynamoDBException("denied", new IOException("disk failure"))
            {
                ErrorCode = "AccessDeniedException",
                StatusCode = HttpStatusCode.Forbidden,
            },
            new AmazonDynamoDBException("denied by code", new TimeoutException("timed out"))
            {
                ErrorCode = "AccessDeniedException",
                StatusCode = HttpStatusCode.BadRequest,
            },
        };

        foreach (var exception in cases)
        {
            await AssertPermanentFailsClosed(exception, RateLimitFailureReason.AccessDenied);
        }
    }

    [Fact]
    public async Task Permanent_error_inside_aggregate_exception_does_not_become_transient()
    {
        var validationWithInner = new AggregateException(
            new AmazonDynamoDBException("invalid", new IOException("disk failure"))
            {
                ErrorCode = "ValidationException",
                StatusCode = HttpStatusCode.BadRequest,
            });
        await AssertPermanentFailsClosed(validationWithInner, RateLimitFailureReason.Configuration);

        var mixed = new AggregateException(
            new HttpRequestException("network"),
            new AmazonDynamoDBException("denied", new IOException("disk failure"))
            {
                ErrorCode = "AccessDeniedException",
                StatusCode = HttpStatusCode.Forbidden,
            });
        await AssertPermanentFailsClosed(mixed, RateLimitFailureReason.AccessDenied);
    }

    [Fact]
    public async Task Expired_operation_budget_cancels_the_token_passed_to_the_shared_store()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var observed = default(CancellationToken);
        var primary = new FakeStore
        {
            HitHandler = async (_, _, cancellationToken) =>
            {
                observed = cancellationToken;
                await Task.Delay(Timeout.Infinite, cancellationToken);
                return RateLimitDecision.Allow("never");
            },
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(timeoutMs: 50), logger, time);

        var decision = await store.HitAsync("acct:slow", Rule()).WaitAsync(TimeSpan.FromSeconds(5));

        Assert.True(decision.Allowed);
        Assert.True(observed.CanBeCanceled);
        Assert.True(observed.IsCancellationRequested);
        Assert.True(store.IsDegraded);
        Assert.Contains(logger.Messages, message => message.Contains("reason=timeout", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Concurrent_recovery_allows_one_probe_and_uses_local_memory_until_release()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var healthy = false;
        var probeStarted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseProbe = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var primaryCalls = 0;
        var primary = new FakeStore
        {
            HitHandler = async (_, rule, _) =>
            {
                var call = Interlocked.Increment(ref primaryCalls);
                if (!healthy)
                {
                    throw new HttpRequestException("dynamo down");
                }

                if (call == 2)
                {
                    probeStarted.TrySetResult(true);
                    await releaseProbe.Task.ConfigureAwait(false);
                }

                return RateLimitDecision.Allow(rule.Name);
            },
        };
        var fallback = new InMemoryRateLimitStore(1000, time, logger);
        var store = new DegradingRateLimitStore(
            primary,
            fallback,
            Options(timeoutMs: 60_000, breakerSeconds: 30),
            logger,
            time);
        var rule = Rule(limit: 1000);

        Assert.True((await store.HitAsync("acct:initial", rule)).Allowed);
        Assert.Equal(1, Volatile.Read(ref primaryCalls));
        Assert.True(store.IsDegraded);

        healthy = true;
        time.Advance(TimeSpan.FromSeconds(31));

        const int concurrency = 20;
        var start = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var tasks = Enumerable.Range(0, concurrency)
            .Select(index => Task.Run(async () =>
            {
                await start.Task.ConfigureAwait(false);
                return await store.HitAsync($"acct:concurrent-{index}", rule).ConfigureAwait(false);
            }))
            .ToArray();

        start.SetResult(true);
        await probeStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        var othersCompleted = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var completed = 0;
        foreach (var task in tasks)
        {
            _ = task.ContinueWith(
                _ =>
                {
                    if (Interlocked.Increment(ref completed) == concurrency - 1)
                    {
                        othersCompleted.TrySetResult(true);
                    }
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }

        await othersCompleted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(2, Volatile.Read(ref primaryCalls));
        Assert.Equal(concurrency, fallback.Count);
        Assert.True(store.IsDegraded);
        Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.recovered"));

        releaseProbe.SetResult(true);
        var decisions = await Task.WhenAll(tasks);

        Assert.All(decisions, decision => Assert.True(decision.Allowed));
        Assert.False(store.IsDegraded);
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
        Assert.Equal(2, Volatile.Read(ref primaryCalls));

        Assert.True((await store.HitAsync("acct:after", rule)).Allowed);
        Assert.Equal(3, Volatile.Read(ref primaryCalls));
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
    }

    [Fact]
    public async Task Primary_timeout_is_transient_and_falls_back_without_throwing()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var primary = new FakeStore
        {
            HitHandler = async (_, _, cancellationToken) =>
            {
                await Task.Delay(Timeout.Infinite, cancellationToken);
                return RateLimitDecision.Allow("never");
            },
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, Options(timeoutMs: 50), logger, time);

        var decision = await store.HitAsync("acct:slow", Rule()).WaitAsync(TimeSpan.FromSeconds(5));

        Assert.True(decision.Allowed);
        Assert.True(store.IsDegraded);
        Assert.Contains(logger.Messages, message => message.Contains("auth.rate_limit.degraded", StringComparison.Ordinal));
        Assert.Contains(logger.Messages, message => message.Contains("reason=timeout", StringComparison.Ordinal));
    }

    [Fact]
    public void Memory_store_is_always_ready()
    {
        var store = new InMemoryRateLimitStore(10, new ManualTimeProvider(), new RecordingLogger());

        Assert.Equal(RateLimitReadiness.Ready(), store.GetReadiness());
    }

    [Fact]
    public async Task Transient_failure_keeps_readiness_ready_degraded_and_recovers_without_restart()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var healthy = false;
        var primary = new FakeStore
        {
            HitHandler = (_, rule, _) => healthy
                ? Task.FromResult(RateLimitDecision.Allow(rule.Name))
                : Task.FromException<RateLimitDecision>(new HttpRequestException("dynamo down")),
            PeekHandler = (_, rule, _) => healthy
                ? Task.FromResult(RateLimitDecision.Allow(rule.Name))
                : Task.FromException<RateLimitDecision>(new HttpRequestException("dynamo down")),
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var options = Options(breakerSeconds: 30);
        var store = new DegradingRateLimitStore(primary, fallback, options, logger, time);
        var monitor = new RateLimitReadinessMonitor(store, options, time);

        Assert.Equal(RateLimitReadiness.Starting(), store.GetReadiness());

        var decision = await store.HitAsync("acct:k", Rule());
        Assert.True(decision.Allowed);
        Assert.Equal(RateLimitReadiness.Degraded("unavailable"), store.GetReadiness());

        healthy = true;
        time.Advance(TimeSpan.FromSeconds(31));
        await monitor.ProbeOnceAsync();

        Assert.Equal(RateLimitReadiness.Ready(), store.GetReadiness());
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
    }

    [Fact]
    public async Task Permanent_errors_mark_not_ready_and_monitor_returns_to_ready_after_correction()
    {
        var cases = new (string Code, HttpStatusCode Status, string ExpectedReason)[]
        {
            ("ResourceNotFoundException", HttpStatusCode.BadRequest, "configuration"),
            ("AccessDeniedException", HttpStatusCode.Forbidden, "access_denied"),
        };

        foreach (var testCase in cases)
        {
            var time = new ManualTimeProvider();
            var logger = new RecordingLogger();
            Exception? failure = new AmazonDynamoDBException("store failure")
            {
                ErrorCode = testCase.Code,
                StatusCode = testCase.Status,
            };
            var primary = new FakeStore
            {
                HitHandler = (_, rule, _) => failure is null
                    ? Task.FromResult(RateLimitDecision.Allow(rule.Name))
                    : Task.FromException<RateLimitDecision>(failure),
                PeekHandler = (_, rule, _) => failure is null
                    ? Task.FromResult(RateLimitDecision.Allow(rule.Name))
                    : Task.FromException<RateLimitDecision>(failure),
            };
            var fallback = new InMemoryRateLimitStore(100, time, logger);
            var options = Options(breakerSeconds: 30);
            var store = new DegradingRateLimitStore(primary, fallback, options, logger, time);
            var monitor = new RateLimitReadinessMonitor(store, options, time);

            await Assert.ThrowsAsync<AmazonDynamoDBException>(() => store.HitAsync("acct:k", Rule()));
            Assert.Equal(RateLimitReadiness.NotReady(testCase.ExpectedReason), store.GetReadiness());
            Assert.Equal(0, fallback.Count);

            await monitor.ProbeOnceAsync();
            Assert.False(store.GetReadiness().IsReady);

            failure = null;
            await monitor.ProbeOnceAsync();
            Assert.Equal(RateLimitReadiness.Ready(), store.GetReadiness());
            Assert.Equal(2, CountEvents(logger.Messages, "auth.rate_limit.store_error"));
            Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
            Assert.Equal(0, CountEvents(logger.Messages, "auth.rate_limit.recovered"));
        }
    }

    [Fact]
    public async Task Starting_store_becomes_ready_degraded_when_primary_is_down_at_startup()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var primary = new FakeStore
        {
            PeekHandler = (_, _, _) => Task.FromException<RateLimitDecision>(new IOException("network down")),
        };
        var fallback = new InMemoryRateLimitStore(100, time, logger);
        var options = Options(breakerSeconds: 30);
        var store = new DegradingRateLimitStore(primary, fallback, options, logger, time);
        var monitor = new RateLimitReadinessMonitor(store, options, time);

        Assert.Equal(RateLimitReadiness.Starting(), store.GetReadiness());
        await monitor.ProbeOnceAsync();

        Assert.Equal(RateLimitReadiness.Degraded("unavailable"), store.GetReadiness());
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.degraded"));
    }

    [Fact]
    public async Task Saturated_memory_store_keeps_existing_counters_and_rejects_new_keys_observably()
    {
        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var store = new InMemoryRateLimitStore(maxEntries: 2, time, logger);
        var rule = Rule(limit: 1, windowSeconds: 60, initialBlockSeconds: 30, maxBlockSeconds: 60);

        Assert.True((await store.HitAsync("blocked", rule)).Allowed);
        Assert.False((await store.HitAsync("blocked", rule)).Allowed); // active block in entry 1
        Assert.True((await store.HitAsync("other", rule)).Allowed);   // entry 2

        var rejected = await store.HitAsync("new-key", rule);
        Assert.False(rejected.Allowed);
        Assert.InRange(rejected.RetryAfterSeconds, 1, 5);
        Assert.True(store.IsSaturated);
        Assert.Equal(2, store.Count);
        Assert.True(store.ContainsState("blocked"));
        Assert.True(store.ContainsState("other"));
        Assert.False(store.ContainsState("new-key"));
        Assert.False((await store.PeekAsync("blocked", rule)).Allowed);
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.memory_saturated"));

        var rejectedAgain = await store.HitAsync("another-new-key", rule);
        Assert.False(rejectedAgain.Allowed);
        Assert.Equal(1, CountEvents(logger.Messages, "auth.rate_limit.memory_saturated"));

        time.Advance(TimeSpan.FromSeconds(61));
        Assert.Equal(0, store.Count);
        Assert.False(store.IsSaturated);
        Assert.True((await store.HitAsync("new-key", rule)).Allowed);
    }
}
