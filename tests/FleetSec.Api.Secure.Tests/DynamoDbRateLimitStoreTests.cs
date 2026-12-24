using Amazon;
using Amazon.DynamoDBv2;
using Amazon.Runtime;
using FleetSec.Api.Secure.RateLimiting;

namespace FleetSec.Api.Secure.Tests;

/// <summary>
/// Integration tests for the DynamoDB store. They run only when DYNAMODB_SERVICE_URL is set
/// (the local evidence run starts DynamoDB Local and exports the URL); otherwise they return
/// without asserting anything so a plain `dotnet test` on a developer machine stays green.
/// </summary>
public class DynamoDbRateLimitStoreTests
{
    private static string? ServiceUrl => Environment.GetEnvironmentVariable("DYNAMODB_SERVICE_URL");

    private static (DynamoDbRateLimitStore Store, AmazonDynamoDBClient Client) NewStore(string table)
    {
        var url = ServiceUrl!;
        var config = new AmazonDynamoDBConfig { ServiceURL = url, RegionEndpoint = RegionEndpoint.USEast1 };
        var client = new AmazonDynamoDBClient(new BasicAWSCredentials("local", "local"), config);
        return (new DynamoDbRateLimitStore(client, table), client);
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
