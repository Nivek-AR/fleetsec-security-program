using System.Reflection;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using FleetSec.Api.Secure.RateLimiting;
using FleetSec.DynamoInit;

namespace FleetSec.Api.Secure.Tests;

/// <summary>
/// Integration tests for the DynamoDB store. They run only when DYNAMODB_SERVICE_URL is set
/// (the local evidence run starts DynamoDB Local and exports the URL); otherwise they return
/// without asserting anything so a plain `dotnet test` on a developer machine stays green.
/// </summary>
public class DynamoDbRateLimitStoreTests
{
    private static string? ServiceUrl => Environment.GetEnvironmentVariable("DYNAMODB_SERVICE_URL");

    private sealed class ManualTimeProvider : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan delta) => _now += delta;
    }

    private class FakeStoreDynamo : DispatchProxy
    {
        public Dictionary<string, Dictionary<string, AttributeValue>> Items { get; } = new(StringComparer.Ordinal);
        public List<string> Calls { get; } = new();

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            var name = targetMethod!.Name;
            Calls.Add(name);
            switch (name)
            {
                case nameof(IAmazonDynamoDB.GetItemAsync):
                    var get = (GetItemRequest)args![0]!;
                    var key = get.Key["pk"].S;
                    var item = Items.TryGetValue(key, out var found)
                        ? new Dictionary<string, AttributeValue>(found)
                        : null;
                    return Task.FromResult(new GetItemResponse { Item = item });
                case nameof(IAmazonDynamoDB.PutItemAsync):
                    var put = (PutItemRequest)args![0]!;
                    Items[put.Item["pk"].S] = new Dictionary<string, AttributeValue>(put.Item);
                    return Task.FromResult(new PutItemResponse());
                case nameof(IAmazonDynamoDB.DeleteItemAsync):
                    var delete = (DeleteItemRequest)args![0]!;
                    Items.Remove(delete.Key["pk"].S);
                    return Task.FromResult(new DeleteItemResponse());
                default:
                    throw new InvalidOperationException($"Unexpected DynamoDB operation: {name}");
            }
        }
    }

    private static (DynamoDbRateLimitStore Store, AmazonDynamoDBClient Client) NewStore(string table)
    {
        // Same client construction as the running application (region first, then the service URL).
        var client = DynamoDbRateLimitStore.CreateClient(ServiceUrl, "us-east-1");
        new DynamoTableInitializer(client, table).EnsureAsync().GetAwaiter().GetResult();
        return (new DynamoDbRateLimitStore(client, table), client);
    }

    [Fact]
    public async Task Initializer_is_idempotent_against_dynamodb_local()
    {
        if (string.IsNullOrWhiteSpace(ServiceUrl))
        {
            return;
        }

        var table = $"fleetsec-init-test-{Guid.NewGuid():N}"[..40];
        using var client = DynamoDbRateLimitStore.CreateClient(ServiceUrl, "us-east-1");
        var initializer = new DynamoTableInitializer(client, table);

        var first = await initializer.EnsureAsync();
        var second = await initializer.EnsureAsync();

        Assert.True(first.Created);
        Assert.True(first.TtlEnabledNow);
        Assert.False(second.Created);
        Assert.False(second.TtlEnabledNow);
    }

    [Fact]
    public async Task Expired_item_kept_past_ttl_is_reset_logically_using_only_data_operations()
    {
        var proxy = DispatchProxy.Create<IAmazonDynamoDB, FakeStoreDynamo>();
        var fake = (FakeStoreDynamo)(object)proxy;
        var time = new ManualTimeProvider();
        var store = new DynamoDbRateLimitStore(proxy, "t", time);
        var rule = new RateLimitRule(
            "ip_account",
            RateLimitScope.Account,
            1,
            TimeSpan.FromSeconds(10),
            TimeSpan.FromSeconds(10),
            TimeSpan.FromSeconds(30));

        Assert.True((await store.HitAsync("acct:k", rule)).Allowed);
        Assert.False((await store.HitAsync("acct:k", rule)).Allowed);
        var stale = await store.GetRawItemAsync("acct:k");
        Assert.NotNull(stale);
        var staleTtl = long.Parse(stale!["ttl"].N);

        // Advance past logical window/block and past the TTL epoch; the item is still stored
        // because DynamoDB TTL deletion is asynchronous and may not have happened yet.
        time.Advance(TimeSpan.FromSeconds(120));
        Assert.True(staleTtl < time.GetUtcNow().ToUnixTimeSeconds());
        Assert.NotNull(await store.GetRawItemAsync("acct:k"));

        Assert.True((await store.PeekAsync("acct:k", rule)).Allowed);
        Assert.True((await store.HitAsync("acct:k", rule)).Allowed);
        var refreshed = await store.GetRawItemAsync("acct:k");
        Assert.NotNull(refreshed);
        Assert.Equal("1", refreshed!["count"].N);
        Assert.True(long.Parse(refreshed["ttl"].N) > staleTtl);

        await store.ResetAsync("acct:k");
        Assert.Null(await store.GetRawItemAsync("acct:k"));
        Assert.All(fake.Calls, call => Assert.Contains(call, new[]
        {
            nameof(IAmazonDynamoDB.GetItemAsync),
            nameof(IAmazonDynamoDB.PutItemAsync),
            nameof(IAmazonDynamoDB.DeleteItemAsync),
        }));
    }

    [Fact]
    public async Task Two_store_instances_share_state_and_items_carry_a_ttl_attribute()
    {
        if (string.IsNullOrWhiteSpace(ServiceUrl))
        {
            return;
        }

        var table = $"fleetsec-ratelimit-test-{Guid.NewGuid():N}"[..40];
        var (replicaA, clientA) = NewStore(table);
        var (replicaB, clientB) = NewStore(table);
        using var _ = clientA;
        using var __ = clientB;
        var rule = new RateLimitRule("ip_account", RateLimitScope.Account, 2, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30));
        var key = "ip:10.0.0.9:acct:abc123";

        Assert.True((await replicaA.HitAsync(key, rule)).Allowed);
        Assert.True((await replicaA.HitAsync(key, rule)).Allowed);

        // Replica B reads the state written by replica A and throttles the third attempt.
        var blocked = await replicaB.HitAsync(key, rule);
        Assert.False(blocked.Allowed);
        Assert.Equal("ip_account", blocked.RuleName);
        Assert.InRange(blocked.RetryAfterSeconds, 1, 30);

        var item = await replicaB.GetRawItemAsync(key);
        Assert.NotNull(item);
        Assert.True(item!.ContainsKey("ttl"), "stored item must carry the DynamoDB TTL attribute");
        var ttl = long.Parse(item["ttl"].N);
        var nowSeconds = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        Assert.InRange(ttl, nowSeconds + 1, nowSeconds + 120);

        // Peek does not spend attempts and Reset clears both replicas.
        Assert.False((await replicaA.PeekAsync(key, rule)).Allowed);
        await replicaA.ResetAsync(key);
        Assert.True((await replicaB.PeekAsync(key, rule)).Allowed);
    }

    [Fact]
    public async Task Interleaved_attempts_across_replicas_share_one_counter()
    {
        if (string.IsNullOrWhiteSpace(ServiceUrl))
        {
            return;
        }

        var table = $"fleetsec-ratelimit-test-{Guid.NewGuid():N}"[..40];
        var (replicaA, clientA) = NewStore(table);
        var (replicaB, clientB) = NewStore(table);
        using var _ = clientA;
        using var __ = clientB;
        var rule = new RateLimitRule("ip", RateLimitScope.Ip, 8, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30));
        var key = "ip:10.0.0.11";

        for (var i = 0; i < 8; i++)
        {
            var store = i % 2 == 0 ? replicaA : replicaB;
            Assert.True((await store.HitAsync(key, rule)).Allowed, $"attempt {i + 1} should be allowed");
        }

        var blockedFromA = await replicaA.HitAsync(key, rule);
        var blockedFromB = await replicaB.HitAsync(key, rule);

        Assert.False(blockedFromA.Allowed);
        Assert.False(blockedFromB.Allowed);
    }

    [Fact]
    public async Task Concurrent_hits_never_admit_more_than_the_limit()
    {
        if (string.IsNullOrWhiteSpace(ServiceUrl))
        {
            return;
        }

        var table = $"fleetsec-ratelimit-test-{Guid.NewGuid():N}"[..40];
        var (replicaA, clientA) = NewStore(table);
        var (replicaB, clientB) = NewStore(table);
        using var _ = clientA;
        using var __ = clientB;
        var rule = new RateLimitRule("ip", RateLimitScope.Ip, 5, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(10), TimeSpan.FromSeconds(30));
        var key = "ip:10.0.0.12";

        var tasks = new List<Task<RateLimitDecision>>();
        for (var i = 0; i < 12; i++)
        {
            var store = i % 2 == 0 ? replicaA : replicaB;
            tasks.Add(store.HitAsync(key, rule));
        }

        var decisions = await Task.WhenAll(tasks);
        var allowed = decisions.Count(decision => decision.Allowed);

        Assert.InRange(allowed, 1, 5);
    }
}
