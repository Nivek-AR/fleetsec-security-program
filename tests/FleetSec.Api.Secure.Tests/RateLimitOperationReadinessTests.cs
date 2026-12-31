using System.Net;
using System.Reflection;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using FleetSec.Api.Secure.RateLimiting;
using FleetSec.DynamoInit;
using Microsoft.Extensions.Logging;

namespace FleetSec.Api.Secure.Tests;

public class RateLimitOperationReadinessTests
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

    private class FakeDynamo : DispatchProxy
    {
        public Dictionary<string, Dictionary<string, AttributeValue>> Items { get; } = new(StringComparer.Ordinal);
        public List<(RateLimitDataOperation Operation, string Key)> Calls { get; } = new();
        public Exception? ReadFailure { get; set; }
        public Exception? WriteFailure { get; set; }
        public Exception? DeleteFailure { get; set; }
        private bool _blockNextGet;
        private TaskCompletionSource<bool>? _blockedGetStarted;
        private TaskCompletionSource<bool>? _blockedGetRelease;
        private Exception? _blockedGetFailure;

        public void BlockNextGet(
            Exception failure,
            TaskCompletionSource<bool> started,
            TaskCompletionSource<bool> release)
        {
            _blockNextGet = true;
            _blockedGetStarted = started;
            _blockedGetRelease = release;
            _blockedGetFailure = failure;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            var method = targetMethod!.Name;
            var request = args![0]!;
            var cancellationToken = args.Length > 1 && args[1] is CancellationToken token ? token : CancellationToken.None;
            switch (method)
            {
                case nameof(IAmazonDynamoDB.GetItemAsync):
                    return HandleGetAsync((GetItemRequest)request, cancellationToken);
                case nameof(IAmazonDynamoDB.PutItemAsync):
                    return HandlePutAsync((PutItemRequest)request);
                case nameof(IAmazonDynamoDB.DeleteItemAsync):
                    return HandleDeleteAsync((DeleteItemRequest)request);
                default:
                    throw new InvalidOperationException($"Unexpected DynamoDB call: {method}");
            }
        }

        private async Task<GetItemResponse> HandleGetAsync(GetItemRequest request, CancellationToken cancellationToken)
        {
            var key = request.Key["pk"].S;
            Calls.Add((RateLimitDataOperation.Read, key));
            if (_blockNextGet)
            {
                _blockNextGet = false;
                var started = _blockedGetStarted!;
                var release = _blockedGetRelease!;
                var failure = _blockedGetFailure;
                started.TrySetResult(true);
                await release.Task.WaitAsync(cancellationToken);
                if (failure is not null)
                {
                    throw failure;
                }
            }

            if (ReadFailure is not null)
            {
                throw ReadFailure;
            }

            var item = Items.TryGetValue(key, out var found)
                ? new Dictionary<string, AttributeValue>(found, StringComparer.Ordinal)
                : null;
            return new GetItemResponse { Item = item };
        }

        private Task<PutItemResponse> HandlePutAsync(PutItemRequest request)
        {
            var key = request.Item["pk"].S;
            Calls.Add((RateLimitDataOperation.Write, key));
            if (WriteFailure is not null)
            {
                return Task.FromException<PutItemResponse>(WriteFailure);
            }

            if (request.ConditionExpression is not null
                && request.Item.TryGetValue("probeOwner", out var requestedOwner))
            {
                if (Items.TryGetValue(key, out var existing)
                    && (!existing.TryGetValue("probeOwner", out var currentOwner)
                        || currentOwner.S != requestedOwner.S))
                {
                    return Task.FromException<PutItemResponse>(
                        new ConditionalCheckFailedException("probe condition failed"));
                }
            }

            Items[key] = new Dictionary<string, AttributeValue>(request.Item, StringComparer.Ordinal);
            return Task.FromResult(new PutItemResponse());
        }

        private Task<DeleteItemResponse> HandleDeleteAsync(DeleteItemRequest request)
        {
            var key = request.Key["pk"].S;
            Calls.Add((RateLimitDataOperation.Delete, key));
            if (DeleteFailure is not null)
            {
                return Task.FromException<DeleteItemResponse>(DeleteFailure);
            }

            if (request.ConditionExpression is not null
                && request.ExpressionAttributeValues is not null
                && request.ExpressionAttributeValues.TryGetValue(":probeOwner", out var expectedOwner))
            {
                if (!Items.TryGetValue(key, out var existing)
                    || !existing.TryGetValue("probeOwner", out var currentOwner)
                    || currentOwner.S != expectedOwner.S)
                {
                    return Task.FromException<DeleteItemResponse>(
                        new ConditionalCheckFailedException("probe condition failed"));
                }
            }

            Items.Remove(key);
            return Task.FromResult(new DeleteItemResponse());
        }
    }

    private sealed record Harness(
        DegradingRateLimitStore Store,
        RateLimitReadinessMonitor Monitor,
        FakeDynamo Fake,
        ManualTimeProvider Time,
        RecordingLogger Logger,
        RateLimitOptions Options);

    private static AmazonDynamoDBException Denied() => new("denied")
    {
        ErrorCode = "AccessDeniedException",
        StatusCode = HttpStatusCode.Forbidden,
    };

    private static RateLimitRule Rule(
        string name = "account",
        int limit = 100,
        int windowSeconds = 60,
        int initialBlockSeconds = 5,
        int maxBlockSeconds = 20) =>
        new(name, RateLimitScope.Account, limit, TimeSpan.FromSeconds(windowSeconds),
            TimeSpan.FromSeconds(initialBlockSeconds), TimeSpan.FromSeconds(maxBlockSeconds));

    private static RateLimitOptions Options(int timeoutMs = 2000, int intervalMs = 2000) =>
        new(
            Rule("ip", 1000),
            Rule("ip_account", 1000),
            Rule("account", 2),
            Rule("global_detect", 1000),
            "dynamodb",
            1000)
        {
            DynamoOperationTimeout = TimeSpan.FromMilliseconds(timeoutMs),
            DynamoMaxRetries = 0,
            BreakerOpenDuration = TimeSpan.FromSeconds(30),
            DynamoReadinessProbeInterval = TimeSpan.FromMilliseconds(intervalMs),
        };

    private static Harness CreateHarness(
        IAmazonDynamoDB? client = null,
        FakeDynamo? fake = null,
        int intervalMs = 2000,
        int timeoutMs = 2000)
    {
        if (client is null || fake is null)
        {
            var proxy = DispatchProxy.Create<IAmazonDynamoDB, FakeDynamo>();
            fake = (FakeDynamo)(object)proxy;
            client = proxy;
        }

        var time = new ManualTimeProvider();
        var logger = new RecordingLogger();
        var options = Options(timeoutMs, intervalMs);
        var primary = new DynamoDbRateLimitStore(client, "fleetsec-test-table", time);
        var fallback = new InMemoryRateLimitStore(1000, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, options, logger, time);
        var monitor = new RateLimitReadinessMonitor(store, options, time, () => 1.0);
        return new Harness(store, monitor, fake, time, logger, options);
    }

    private static async Task AdvanceAndRunRecoveryAsync(Harness harness, TimeSpan? advance = null)
    {
        await harness.Monitor.RunRecoveryPassAsync();
        harness.Time.Advance(advance ?? TimeSpan.FromSeconds(120));
        await harness.Monitor.RunRecoveryPassAsync();
    }

    private static int CountReadinessEvents(RecordingLogger logger, string operation, string state) =>
        logger.Messages.Count(message =>
            message.Contains("auth.rate_limit.readiness", StringComparison.Ordinal)
            && message.Contains($"operation={operation} ", StringComparison.Ordinal)
            && message.Contains($"state={state} ", StringComparison.Ordinal));

    [Fact]
    public async Task Real_dynamodb_local_operations_are_probed_directly_cleaned_and_keep_real_counters_intact()
    {
        var serviceUrl = Environment.GetEnvironmentVariable("DYNAMODB_SERVICE_URL");
        if (string.IsNullOrWhiteSpace(serviceUrl))
        {
            return;
        }

        var table = $"fleetsec-readiness-test-{Guid.NewGuid():N}"[..40];
        using var client = DynamoDbRateLimitStore.CreateClient(serviceUrl, "us-east-1");
        await new DynamoTableInitializer(client, table).EnsureAsync();

        // Use the real clock: DynamoDB Local enforces TTL against the wall clock, so a fixed
        // historical manual time would make every written item already expired and let the TTL
        // sweeper delete the real counter between reads.
        var time = TimeProvider.System;
        var logger = new RecordingLogger();
        var options = Options(intervalMs: 500);
        var primary = new DynamoDbRateLimitStore(client, table, time);
        var fallback = new InMemoryRateLimitStore(1000, time, logger);
        var store = new DegradingRateLimitStore(primary, fallback, options, logger, time);
        var monitor = new RateLimitReadinessMonitor(store, options, TimeProvider.System, () => 1.0);

        await monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.Ready(), store.GetReadiness());
        Assert.StartsWith(RateLimitProbeKeys.ReservedPrefix, store.ProbeKey, StringComparison.Ordinal);
        Assert.Null(await primary.GetRawItemAsync(store.ProbeKey));

        var realKey = RateLimiter.IpAccountKey("203.0.113.9", "ABCDEF");
        Assert.True((await store.HitAsync(realKey, Rule(limit: 5))).Allowed);
        var before = await primary.GetRawItemAsync(realKey);
        Assert.NotNull(before);

        await store.ProbeOperationAsync(RateLimitDataOperation.Read);
        await store.ProbeOperationAsync(RateLimitDataOperation.Write);
        await store.ProbeOperationAsync(RateLimitDataOperation.Delete);
        Assert.Null(await primary.GetRawItemAsync(store.ProbeKey));

        // DeleteItem on an absent item with a conditional expression fails the condition but
        // proves the permission; it must remain Healthy and ready.
        await store.ProbeOperationAsync(RateLimitDataOperation.Delete);
        Assert.Equal(RateLimitReadiness.Ready(), store.GetReadiness());
        Assert.False(store.IsPermanent(RateLimitDataOperation.Delete));

        var after = await primary.GetRawItemAsync(realKey);
        Assert.NotNull(after);
        Assert.Equal(before!["count"].N, after!["count"].N);
        Assert.Equal(before["windowStart"].N, after["windowStart"].N);
        Assert.Equal(before["blockedUntil"].N, after["blockedUntil"].N);
        Assert.Equal(before["strikes"].N, after["strikes"].N);
        Assert.Equal(before["ttl"].N, after["ttl"].N);
    }

    [Fact]
    public void Memory_store_is_always_ready()
    {
        var store = new InMemoryRateLimitStore(10, new ManualTimeProvider(), new RecordingLogger());

        Assert.Equal(RateLimitReadiness.Ready(), store.GetReadiness());
    }

    [Fact]
    public async Task Write_and_delete_denied_with_read_allowed_stay_not_ready_and_reads_do_not_rehabilitate_them()
    {
        var harness = CreateHarness();
        harness.Fake.WriteFailure = Denied();
        harness.Fake.DeleteFailure = Denied();

        Assert.Equal(RateLimitReadiness.Starting(), harness.Store.GetReadiness());
        await harness.Monitor.RunInitialChecksAsync();

        Assert.Equal(RateLimitReadiness.NotReady(), harness.Store.GetReadiness());
        Assert.False(harness.Store.IsPermanent(RateLimitDataOperation.Read));
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Write));
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Delete));

        for (var i = 0; i < 5; i++)
        {
            Assert.True((await harness.Store.PeekAsync("acct:real-key", Rule())).Allowed);
        }

        Assert.Equal(RateLimitReadiness.NotReady(), harness.Store.GetReadiness());
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Write));
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Delete));
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "write", "permanent"));
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "delete", "permanent"));
    }

    [Fact]
    public async Task Write_denied_from_startup_never_marks_ready()
    {
        var harness = CreateHarness();
        harness.Fake.WriteFailure = Denied();

        Assert.False(harness.Store.GetReadiness().IsReady);
        await harness.Monitor.RunInitialChecksAsync();

        Assert.Equal(RateLimitReadiness.NotReady(), harness.Store.GetReadiness());
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Write));
        Assert.True((await harness.Store.PeekAsync("acct:real-key", Rule())).Allowed);
        Assert.Equal(RateLimitReadiness.NotReady(), harness.Store.GetReadiness());
        Assert.Equal(0, CountReadinessEvents(harness.Logger, "write", "healthy"));
    }

    [Fact]
    public async Task Recovery_checks_only_the_affected_operation_and_delete_recovery_cleans_the_probe_key()
    {
        var writeCase = CreateHarness();
        writeCase.Fake.WriteFailure = Denied();
        await writeCase.Monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.NotReady(), writeCase.Store.GetReadiness());
        var getCallsBefore = writeCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Read);
        var deleteCallsBefore = writeCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Delete);
        var putCallsBefore = writeCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Write);

        writeCase.Fake.WriteFailure = null;
        await AdvanceAndRunRecoveryAsync(writeCase);

        Assert.Equal(RateLimitReadiness.Ready(), writeCase.Store.GetReadiness());
        Assert.Equal(getCallsBefore, writeCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Read));
        Assert.Equal(deleteCallsBefore, writeCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Delete));
        Assert.True(writeCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Write) > putCallsBefore);

        var deleteCase = CreateHarness();
        deleteCase.Fake.DeleteFailure = Denied();
        await deleteCase.Monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.NotReady(), deleteCase.Store.GetReadiness());
        Assert.True(deleteCase.Fake.Items.ContainsKey(deleteCase.Store.ProbeKey));
        var deleteGetBefore = deleteCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Read);
        var deletePutBefore = deleteCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Write);

        deleteCase.Fake.DeleteFailure = null;
        await AdvanceAndRunRecoveryAsync(deleteCase);

        Assert.Equal(RateLimitReadiness.Ready(), deleteCase.Store.GetReadiness());
        Assert.Equal(deleteGetBefore, deleteCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Read));
        Assert.Equal(deletePutBefore, deleteCase.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Write));
        Assert.False(deleteCase.Fake.Items.ContainsKey(deleteCase.Store.ProbeKey));
    }

    [Fact]
    public async Task Write_and_delete_denied_together_recover_independently()
    {
        var harness = CreateHarness();
        harness.Fake.WriteFailure = Denied();
        harness.Fake.DeleteFailure = Denied();
        await harness.Monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.NotReady(), harness.Store.GetReadiness());

        harness.Fake.WriteFailure = null;
        await AdvanceAndRunRecoveryAsync(harness);

        Assert.False(harness.Store.IsPermanent(RateLimitDataOperation.Write));
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Delete));
        Assert.Equal(RateLimitReadiness.NotReady(), harness.Store.GetReadiness());
        Assert.True(harness.Fake.Items.ContainsKey(harness.Store.ProbeKey));
        var putCallsAfterWriteRecovery = harness.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Write);

        harness.Fake.DeleteFailure = null;
        await AdvanceAndRunRecoveryAsync(harness);

        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        Assert.Equal(putCallsAfterWriteRecovery, harness.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Write));
        Assert.False(harness.Fake.Items.ContainsKey(harness.Store.ProbeKey));
    }

    [Fact]
    public async Task All_three_operations_revoked_from_ready_recover_without_login_traffic()
    {
        var harness = CreateHarness();
        await harness.Monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());

        harness.Fake.DeleteFailure = Denied();
        await Assert.ThrowsAsync<AmazonDynamoDBException>(() => harness.Store.ResetAsync("acct:real-key"));
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Delete));

        harness.Fake.WriteFailure = Denied();
        await Assert.ThrowsAsync<AmazonDynamoDBException>(() => harness.Store.HitAsync("acct:real-key", Rule()));
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Write));

        harness.Fake.ReadFailure = Denied();
        await Assert.ThrowsAsync<AmazonDynamoDBException>(() => harness.Store.PeekAsync("acct:real-key", Rule()));
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Read));
        Assert.Equal(RateLimitReadiness.NotReady(), harness.Store.GetReadiness());

        harness.Fake.ReadFailure = null;
        harness.Fake.WriteFailure = null;
        harness.Fake.DeleteFailure = null;
        await AdvanceAndRunRecoveryAsync(harness);

        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        Assert.False(harness.Store.IsPermanent(RateLimitDataOperation.Read));
        Assert.False(harness.Store.IsPermanent(RateLimitDataOperation.Write));
        Assert.False(harness.Store.IsPermanent(RateLimitDataOperation.Delete));
    }

    [Fact]
    public async Task Initial_checks_call_each_dynamodb_operation_directly_once_in_order()
    {
        var harness = CreateHarness();

        await harness.Monitor.RunInitialChecksAsync();

        Assert.Equal(
            new[] { RateLimitDataOperation.Read, RateLimitDataOperation.Write, RateLimitDataOperation.Delete },
            harness.Fake.Calls.Select(call => call.Operation).ToArray());
        Assert.All(harness.Fake.Calls, call => Assert.Equal(harness.Store.ProbeKey, call.Key));
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
    }

    [Fact]
    public async Task Probe_conditions_never_overwrite_or_delete_foreign_items()
    {
        var harness = CreateHarness();
        harness.Fake.Items[harness.Store.ProbeKey] = new Dictionary<string, AttributeValue>
        {
            ["pk"] = new() { S = harness.Store.ProbeKey },
            ["probeOwner"] = new() { S = "foreign-owner" },
            ["sentinel"] = new() { S = "untouched" },
        };

        await harness.Monitor.RunInitialChecksAsync();

        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        var item = harness.Fake.Items[harness.Store.ProbeKey];
        Assert.Equal("foreign-owner", item["probeOwner"].S);
        Assert.Equal("untouched", item["sentinel"].S);
    }

    [Fact]
    public async Task Conditional_delete_not_met_proves_delete_permission_and_stays_healthy()
    {
        var harness = CreateHarness();
        await harness.Monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        Assert.False(harness.Fake.Items.ContainsKey(harness.Store.ProbeKey));

        var deleteCallsBefore = harness.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Delete);
        await harness.Store.ProbeOperationAsync(RateLimitDataOperation.Delete);

        Assert.True(harness.Fake.Calls.Count(call => call.Operation == RateLimitDataOperation.Delete) > deleteCallsBefore);
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        Assert.False(harness.Store.IsPermanent(RateLimitDataOperation.Delete));
        Assert.Equal(0, CountReadinessEvents(harness.Logger, "delete", "permanent"));
    }

    [Fact]
    public async Task Probe_keys_are_reserved_unique_per_replica_bounded_and_touch_no_real_counters()
    {
        var proxy = DispatchProxy.Create<IAmazonDynamoDB, FakeDynamo>();
        var fake = (FakeDynamo)(object)proxy;
        var replicaA = CreateHarness(proxy, fake);
        var replicaB = CreateHarness(proxy, fake);

        Assert.StartsWith(RateLimitProbeKeys.ReservedPrefix, replicaA.Store.ProbeKey, StringComparison.Ordinal);
        Assert.StartsWith(RateLimitProbeKeys.ReservedPrefix, replicaB.Store.ProbeKey, StringComparison.Ordinal);
        Assert.NotEqual(replicaA.Store.ProbeKey, replicaB.Store.ProbeKey);
        Assert.DoesNotContain(RateLimitProbeKeys.ReservedPrefix, RateLimiter.IpKey("203.0.113.9"), StringComparison.Ordinal);
        Assert.DoesNotContain(RateLimitProbeKeys.ReservedPrefix, RateLimiter.IpAccountKey("203.0.113.9", "ABCDEF"), StringComparison.Ordinal);
        Assert.DoesNotContain(RateLimitProbeKeys.ReservedPrefix, RateLimiter.AccountKey("ABCDEF"), StringComparison.Ordinal);

        await replicaA.Monitor.RunInitialChecksAsync();
        await replicaB.Monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.Ready(), replicaA.Store.GetReadiness());
        Assert.Equal(RateLimitReadiness.Ready(), replicaB.Store.GetReadiness());
        Assert.DoesNotContain(fake.Items.Keys, key => key.StartsWith(RateLimitProbeKeys.ReservedPrefix, StringComparison.Ordinal));

        var realKey = RateLimiter.IpAccountKey("203.0.113.9", "ABCDEF");
        Assert.True((await replicaA.Store.HitAsync(realKey, Rule(limit: 5))).Allowed);
        var realItemBefore = new Dictionary<string, AttributeValue>(fake.Items[realKey], StringComparer.Ordinal);

        await replicaA.Monitor.RunInitialChecksAsync();
        await replicaB.Monitor.RunInitialChecksAsync();

        Assert.Equal(realItemBefore["count"].N, fake.Items[realKey]["count"].N);
        Assert.Equal(realItemBefore["windowStart"].N, fake.Items[realKey]["windowStart"].N);
        Assert.Equal(realItemBefore["strikes"].N, fake.Items[realKey]["strikes"].N);
        Assert.Single(fake.Items.Keys);
        Assert.Contains(realKey, fake.Items.Keys);
        Assert.DoesNotContain(fake.Items.Keys, key => key.StartsWith(RateLimitProbeKeys.ReservedPrefix, StringComparison.Ordinal));
    }

    [Fact]
    public async Task Probe_key_accumulation_is_bounded_even_when_delete_is_denied_and_delete_cleans_it_later()
    {
        var harness = CreateHarness();
        harness.Fake.DeleteFailure = Denied();
        await harness.Monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.NotReady(), harness.Store.GetReadiness());
        Assert.True(harness.Fake.Items.TryGetValue(harness.Store.ProbeKey, out var probeItem));
        Assert.True(probeItem!.ContainsKey("ttl"));
        var ttl = long.Parse(probeItem["ttl"].N);
        Assert.InRange(ttl, harness.Time.GetUtcNow().ToUnixTimeSeconds() + 1,
            harness.Time.GetUtcNow().ToUnixTimeSeconds() + DegradingRateLimitStore.ProbeTtlSeconds);

        for (var i = 0; i < 3; i++)
        {
            harness.Time.Advance(TimeSpan.FromSeconds(2));
            await harness.Store.ProbeOperationAsync(RateLimitDataOperation.Write);
        }

        var probeKeys = harness.Fake.Items.Keys
            .Where(key => key.StartsWith(RateLimitProbeKeys.ReservedPrefix, StringComparison.Ordinal))
            .ToList();
        Assert.Single(probeKeys);
        Assert.Equal(harness.Store.ProbeKey, probeKeys[0]);

        harness.Fake.DeleteFailure = null;
        await AdvanceAndRunRecoveryAsync(harness);
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        Assert.Empty(harness.Fake.Items.Keys);
    }

    [Fact]
    public async Task Starting_with_dynamodb_down_is_degraded_ready_and_serves_from_fallback()
    {
        var harness = CreateHarness();
        harness.Fake.ReadFailure = new HttpRequestException("network down");
        harness.Fake.WriteFailure = new HttpRequestException("network down");
        harness.Fake.DeleteFailure = new HttpRequestException("network down");

        await harness.Monitor.RunInitialChecksAsync();

        Assert.Equal(RateLimitReadiness.Degraded(), harness.Store.GetReadiness());
        Assert.True(harness.Store.GetReadiness().IsReady);
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "read", "transient"));
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "write", "transient"));
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "delete", "transient"));

        var decision = await harness.Store.HitAsync("acct:k", Rule());
        Assert.True(decision.Allowed);
        Assert.True(harness.Store.IsDegraded);
        Assert.Equal(RateLimitReadiness.Degraded(), harness.Store.GetReadiness());
        Assert.Equal(1, harness.Logger.Messages.Count(message =>
            message.Contains("auth.rate_limit.degraded", StringComparison.Ordinal)));
        Assert.Equal(0, harness.Logger.Messages.Count(message =>
            message.Contains("state=permanent", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Transient_outage_degrades_and_real_traffic_recovery_restores_ready_with_single_event_and_counters()
    {
        var harness = CreateHarness();
        var rule = Rule(limit: 3);
        const string key = "acct:current";
        await harness.Monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        var healthyReadEventsBefore = CountReadinessEvents(harness.Logger, "read", "healthy");

        // Two real hits leave current counters stored in DynamoDB before the outage.
        Assert.True((await harness.Store.HitAsync(key, rule)).Allowed);
        Assert.True((await harness.Store.HitAsync(key, rule)).Allowed);
        var storedBefore = new Dictionary<string, AttributeValue>(harness.Fake.Items[key], StringComparer.Ordinal);
        Assert.Equal("2", storedBefore["count"].N);

        // A real transient GetItem failure opens the circuit and marks only read as degraded.
        harness.Fake.ReadFailure = new HttpRequestException("dynamo down");
        Assert.True((await harness.Store.HitAsync(key, rule)).Allowed);
        Assert.True(harness.Store.IsDegraded);
        Assert.Equal(RateLimitReadiness.Degraded(), harness.Store.GetReadiness());
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "read", "transient"));
        Assert.Equal(0, CountReadinessEvents(harness.Logger, "write", "transient"));
        Assert.Equal(0, CountReadinessEvents(harness.Logger, "delete", "transient"));
        Assert.Equal(1, harness.Logger.Messages.Count(message =>
            message.Contains("auth.rate_limit.degraded", StringComparison.Ordinal)));
        Assert.Equal(storedBefore["count"].N, harness.Fake.Items[key]["count"].N);

        // While the circuit is open, real traffic uses local memory and never calls DynamoDB.
        harness.Fake.ReadFailure = null;
        harness.Time.Advance(TimeSpan.FromSeconds(5));
        var primaryCallsWhileOpen = harness.Fake.Calls.Count;
        Assert.True((await harness.Store.HitAsync(key, rule)).Allowed);
        Assert.True((await harness.Store.HitAsync(key, rule)).Allowed);
        Assert.False((await harness.Store.HitAsync(key, rule)).Allowed);
        Assert.Equal(primaryCallsWhileOpen, harness.Fake.Calls.Count);
        Assert.Equal(1, harness.Logger.Messages.Count(message =>
            message.Contains("auth.rate_limit.degraded", StringComparison.Ordinal)));
        Assert.Equal(0, harness.Logger.Messages.Count(message =>
            message.Contains("auth.rate_limit.recovered", StringComparison.Ordinal)));

        // After the controlled clock passes the breaker cooldown, the monitor does not globally reset
        // a transient state; the next real call probes DynamoDB and recovers the operation.
        harness.Time.Advance(TimeSpan.FromSeconds(26));
        await harness.Monitor.RunRecoveryPassAsync();
        Assert.Equal(RateLimitReadiness.Degraded(), harness.Store.GetReadiness());
        Assert.Equal(0, harness.Logger.Messages.Count(message =>
            message.Contains("auth.rate_limit.recovered", StringComparison.Ordinal)));

        var recoveredDecision = await harness.Store.HitAsync(key, rule);

        Assert.False(recoveredDecision.Allowed);
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        Assert.False(harness.Store.IsDegraded);
        Assert.Equal("3", harness.Fake.Items[key]["count"].N);
        Assert.Equal(healthyReadEventsBefore + 1, CountReadinessEvents(harness.Logger, "read", "healthy"));
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "read", "transient"));
        Assert.Equal(1, harness.Logger.Messages.Count(message =>
            message.Contains("auth.rate_limit.recovered", StringComparison.Ordinal)));

        await harness.Store.PeekAsync(key, rule);
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        Assert.Equal(healthyReadEventsBefore + 1, CountReadinessEvents(harness.Logger, "read", "healthy"));
        Assert.Equal(1, harness.Logger.Messages.Count(message =>
            message.Contains("auth.rate_limit.recovered", StringComparison.Ordinal)));
    }

    [Fact]
    public async Task Concurrent_and_stale_results_cannot_override_newer_operation_state()
    {
        var harness = CreateHarness();
        await harness.Monitor.RunInitialChecksAsync();
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        var observer = (IRateLimitOperationObserver)harness.Store;

        var staleWrite = observer.BeginOperation(RateLimitDataOperation.Write);
        var newerWrite = observer.BeginOperation(RateLimitDataOperation.Write);
        observer.CompleteOperation(RateLimitDataOperation.Write, newerWrite, Denied());
        observer.CompleteOperation(RateLimitDataOperation.Write, staleWrite);
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Write));

        var transientWhilePermanent = observer.BeginOperation(RateLimitDataOperation.Write);
        observer.CompleteOperation(
            RateLimitDataOperation.Write,
            transientWhilePermanent,
            new HttpRequestException("transient"));
        Assert.True(harness.Store.IsPermanent(RateLimitDataOperation.Write));

        var recoveredWrite = observer.BeginOperation(RateLimitDataOperation.Write);
        observer.CompleteOperation(RateLimitDataOperation.Write, recoveredWrite);
        Assert.False(harness.Store.IsPermanent(RateLimitDataOperation.Write));
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());

        var staleRead = observer.BeginOperation(RateLimitDataOperation.Read);
        var newerRead = observer.BeginOperation(RateLimitDataOperation.Read);
        observer.CompleteOperation(RateLimitDataOperation.Read, newerRead);
        observer.CompleteOperation(RateLimitDataOperation.Read, staleRead, Denied());
        Assert.False(harness.Store.IsPermanent(RateLimitDataOperation.Read));
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());

        var started = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        harness.Fake.BlockNextGet(Denied(), started, release);
        var staleTask = harness.Store.PeekAsync("acct:stale", Rule());
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True((await harness.Store.PeekAsync("acct:fresh", Rule())).Allowed);
        release.TrySetResult(true);
        await Assert.ThrowsAsync<AmazonDynamoDBException>(() => staleTask);

        Assert.False(harness.Store.IsPermanent(RateLimitDataOperation.Read));
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
    }

    [Fact]
    public async Task Readiness_events_log_only_state_transitions_without_probe_keys_or_table_names()
    {
        var harness = CreateHarness();
        harness.Fake.WriteFailure = Denied();
        await harness.Monitor.RunInitialChecksAsync();
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "write", "permanent"));

        await AdvanceAndRunRecoveryAsync(harness);
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "write", "permanent"));

        harness.Fake.WriteFailure = null;
        await AdvanceAndRunRecoveryAsync(harness);
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "write", "healthy"));
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());

        var readHealthyEvents = CountReadinessEvents(harness.Logger, "read", "healthy");
        for (var i = 0; i < 5; i++)
        {
            Assert.True((await harness.Store.PeekAsync("acct:stable", Rule())).Allowed);
        }

        await harness.Monitor.RunRecoveryPassAsync();
        Assert.Equal(RateLimitReadiness.Ready(), harness.Store.GetReadiness());
        Assert.Equal(readHealthyEvents, CountReadinessEvents(harness.Logger, "read", "healthy"));
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "write", "permanent"));
        Assert.Equal(1, CountReadinessEvents(harness.Logger, "write", "healthy"));
        Assert.All(harness.Logger.Messages, message =>
        {
            Assert.DoesNotContain(RateLimitProbeKeys.ReservedPrefix, message, StringComparison.Ordinal);
            Assert.DoesNotContain(harness.Store.ProbeKey, message, StringComparison.Ordinal);
            Assert.DoesNotContain("fleetsec-test-table", message, StringComparison.Ordinal);
            Assert.DoesNotContain("AccessDeniedException", message, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void Recovery_delay_is_bounded_by_configurable_interval_and_backoff_cap()
    {
        var harness = CreateHarness(intervalMs: 1000);
        Assert.Equal(TimeSpan.FromMilliseconds(1000), harness.Monitor.ComputeRecoveryDelay(0));
        Assert.Equal(TimeSpan.FromMilliseconds(2000), harness.Monitor.ComputeRecoveryDelay(1));
        Assert.Equal(TimeSpan.FromMilliseconds(4000), harness.Monitor.ComputeRecoveryDelay(2));
        Assert.Equal(TimeSpan.FromSeconds(30), harness.Monitor.ComputeRecoveryDelay(10));

        var halfJitter = new RateLimitReadinessMonitor(
            harness.Store,
            harness.Options,
            harness.Time,
            () => 0.0);
        Assert.Equal(TimeSpan.FromMilliseconds(500), halfJitter.ComputeRecoveryDelay(0));
        Assert.Equal(TimeSpan.FromSeconds(15), halfJitter.ComputeRecoveryDelay(10));
    }

    [Fact]
    public void Readiness_interval_from_environment_is_clamped_and_defaults_to_two_seconds()
    {
        var original = Environment.GetEnvironmentVariable("AUTH_DYNAMO_READINESS_INTERVAL_MS");
        try
        {
            Environment.SetEnvironmentVariable("AUTH_DYNAMO_READINESS_INTERVAL_MS", null);
            Assert.Equal(TimeSpan.FromSeconds(2), RateLimitOptions.FromEnvironment().DynamoReadinessProbeInterval);

            Environment.SetEnvironmentVariable("AUTH_DYNAMO_READINESS_INTERVAL_MS", "1");
            Assert.Equal(TimeSpan.FromMilliseconds(500), RateLimitOptions.FromEnvironment().DynamoReadinessProbeInterval);

            Environment.SetEnvironmentVariable("AUTH_DYNAMO_READINESS_INTERVAL_MS", "999999");
            Assert.Equal(TimeSpan.FromSeconds(30), RateLimitOptions.FromEnvironment().DynamoReadinessProbeInterval);

            Environment.SetEnvironmentVariable("AUTH_DYNAMO_READINESS_INTERVAL_MS", "1234");
            Assert.Equal(TimeSpan.FromMilliseconds(1234), RateLimitOptions.FromEnvironment().DynamoReadinessProbeInterval);
        }
        finally
        {
            Environment.SetEnvironmentVariable("AUTH_DYNAMO_READINESS_INTERVAL_MS", original);
        }
    }
}
