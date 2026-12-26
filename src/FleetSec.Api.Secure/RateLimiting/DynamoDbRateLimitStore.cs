using System.Globalization;
using Amazon;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using Amazon.Runtime;

namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// DynamoDB rate-limit store (one item per key, partition key <c>pk</c>) used by Secure in AWS so
/// every task replica shares the counters. Each item carries a <c>ttl</c> attribute (epoch seconds)
/// for DynamoDB TTL expiry, and the state itself expires by window/block anyway. Writes are
/// conditional on the previous values, so concurrent replicas cannot lose increments.
/// </summary>
public sealed class DynamoDbRateLimitStore : IRateLimitStore, IDisposable
{
    private const int MaxWriteAttempts = 6;

    private readonly IAmazonDynamoDB _client;
    private readonly string _tableName;
    private readonly TimeProvider _time;
    private readonly bool _ownsClient;
    private readonly SemaphoreSlim _tableGate = new(1, 1);
    private bool _tableInitialized;

    public DynamoDbRateLimitStore(IAmazonDynamoDB client, string tableName, TimeProvider? timeProvider = null, bool ownsClient = false)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        _tableName = string.IsNullOrWhiteSpace(tableName) ? "fleetsec-rate-limits" : tableName;
        _time = timeProvider ?? TimeProvider.System;
        _ownsClient = ownsClient;
    }

    /// <summary>
    /// Builds a DynamoDB client from the environment. When DYNAMODB_SERVICE_URL is set (DynamoDB
    /// Local) and no AWS credentials are present, the local dummy credentials are used: they are
    /// not secrets and the endpoint is local.
    /// </summary>
    public static DynamoDbRateLimitStore FromEnvironment(RateLimitOptions? options = null)
    {
        var table = Environment.GetEnvironmentVariable("DYNAMODB_TABLE") ?? "fleetsec-rate-limits";
        var serviceUrl = Environment.GetEnvironmentVariable("DYNAMODB_SERVICE_URL");
        var region = Environment.GetEnvironmentVariable("AWS_REGION") ?? "us-east-1";
        var timeout = options?.DynamoOperationTimeout ?? TimeSpan.FromSeconds(3);
        var maxRetries = options?.DynamoMaxRetries ?? 1;
        return new DynamoDbRateLimitStore(
            CreateClient(serviceUrl, region, timeout, maxRetries),
            table,
            ownsClient: true);
    }

    /// <summary>
    /// Builds the DynamoDB client. The region is set first and the service URL afterwards: setting
    /// RegionEndpoint after ServiceURL resets the endpoint back to the public AWS endpoint. Short
    /// HTTP timeouts and bounded SDK retries keep the login path from hanging during an outage.
    /// </summary>
    public static AmazonDynamoDBClient CreateClient(
        string? serviceUrl,
        string region,
        TimeSpan? timeout = null,
        int? maxRetries = null)
    {
        var config = new AmazonDynamoDBConfig
        {
            RegionEndpoint = RegionEndpoint.GetBySystemName(region),
            Timeout = timeout ?? TimeSpan.FromSeconds(3),
            MaxErrorRetry = maxRetries ?? 1,
        };
        if (string.IsNullOrWhiteSpace(serviceUrl))
        {
            return new AmazonDynamoDBClient(config);
        }

        config.ServiceURL = serviceUrl;
        var hasEnvCredentials = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("AWS_ACCESS_KEY_ID"));
        return hasEnvCredentials
            ? new AmazonDynamoDBClient(config)
            : new AmazonDynamoDBClient(new BasicAWSCredentials("local", "local"), config);
    }

    public async Task<RateLimitDecision> HitAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default)
    {
        await EnsureTableAsync(cancellationToken);
        for (var attempt = 0; attempt < MaxWriteAttempts; attempt++)
        {
            var previous = await ReadStateAsync(key, cancellationToken);
            var nowMs = _time.GetUtcNow().ToUnixTimeMilliseconds();
            var (next, decision) = RateLimitMath.Apply(previous, nowMs, rule);
            var ttl = RateLimitMath.ExpiryEpochSeconds(next, rule, nowMs);
            if (await TryWriteAsync(key, next, ttl, previous, cancellationToken))
            {
                return decision;
            }

            await Task.Delay(Random.Shared.Next(5, 25), cancellationToken);
        }

        // Persistent contention: be conservative for this single attempt only.
        return RateLimitDecision.Block(rule.Name, 1);
    }

    public async Task<RateLimitDecision> PeekAsync(string key, RateLimitRule rule, CancellationToken cancellationToken = default)
    {
        await EnsureTableAsync(cancellationToken);
        var state = await ReadStateAsync(key, cancellationToken);
        var nowMs = _time.GetUtcNow().ToUnixTimeMilliseconds();
        return RateLimitMath.Peek(state, nowMs, rule).Decision;
    }

    public async Task ResetAsync(string key, CancellationToken cancellationToken = default)
    {
        await EnsureTableAsync(cancellationToken);
        await _client.DeleteItemAsync(
            new DeleteItemRequest
            {
                TableName = _tableName,
                Key = new Dictionary<string, AttributeValue> { ["pk"] = new() { S = key } },
            },
            cancellationToken);
    }

    /// <summary>Raw item as stored (used by tests to assert the TTL attribute).</summary>
    public async Task<Dictionary<string, AttributeValue>?> GetRawItemAsync(string key, CancellationToken cancellationToken = default)
    {
        await EnsureTableAsync(cancellationToken);
        var response = await _client.GetItemAsync(
            new GetItemRequest
            {
                TableName = _tableName,
                Key = new Dictionary<string, AttributeValue> { ["pk"] = new() { S = key } },
                ConsistentRead = true,
            },
            cancellationToken);
        return response.IsItemSet ? response.Item : null;
    }

    public void Dispose()
    {
        _tableGate.Dispose();
        if (_ownsClient)
        {
            _client.Dispose();
        }
    }

    private async Task<RateLimitCounterState?> ReadStateAsync(string key, CancellationToken cancellationToken)
    {
        var response = await _client.GetItemAsync(
            new GetItemRequest
            {
                TableName = _tableName,
                Key = new Dictionary<string, AttributeValue> { ["pk"] = new() { S = key } },
                ConsistentRead = true,
            },
            cancellationToken);
        if (!response.IsItemSet)
        {
            return null;
        }

        var item = response.Item;
        return new RateLimitCounterState(
            ParseLong(item, "count"),
            ParseLong(item, "windowStart"),
            ParseLong(item, "blockedUntil"),
            (int)ParseLong(item, "strikes"));
    }

    private async Task<bool> TryWriteAsync(
        string key,
        RateLimitCounterState state,
        long ttlEpochSeconds,
        RateLimitCounterState? previous,
        CancellationToken cancellationToken)
    {
        var request = new PutItemRequest
        {
            TableName = _tableName,
            Item = new Dictionary<string, AttributeValue>
            {
                ["pk"] = new() { S = key },
                ["count"] = Number(state.Count),
                ["windowStart"] = Number(state.WindowStartMs),
                ["blockedUntil"] = Number(state.BlockedUntilMs),
                ["strikes"] = Number(state.Strikes),
                ["ttl"] = Number(ttlEpochSeconds),
            },
        };

        if (previous is null)
        {
            request.ConditionExpression = "attribute_not_exists(pk)";
        }
        else
        {
            request.ConditionExpression = "#c = :c AND #ws = :ws AND #st = :st";
            request.ExpressionAttributeNames = new Dictionary<string, string>
            {
                ["#c"] = "count",
                ["#ws"] = "windowStart",
                ["#st"] = "strikes",
            };
            request.ExpressionAttributeValues = new Dictionary<string, AttributeValue>
            {
                [":c"] = Number(previous.Count),
                [":ws"] = Number(previous.WindowStartMs),
                [":st"] = Number(previous.Strikes),
            };
        }

        try
        {
            await _client.PutItemAsync(request, cancellationToken);
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            return false;
        }
    }

    private async Task EnsureTableAsync(CancellationToken cancellationToken)
    {
        if (_tableInitialized)
        {
            return;
        }

        await _tableGate.WaitAsync(cancellationToken);
        try
        {
            if (_tableInitialized)
            {
                return;
            }

            try
            {
                await _client.DescribeTableAsync(_tableName, cancellationToken);
            }
            catch (ResourceNotFoundException)
            {
                try
                {
                    await _client.CreateTableAsync(
                        new CreateTableRequest
                        {
                            TableName = _tableName,
                            BillingMode = BillingMode.PAY_PER_REQUEST,
                            AttributeDefinitions = new List<AttributeDefinition> { new("pk", ScalarAttributeType.S) },
                            KeySchema = new List<KeySchemaElement> { new("pk", KeyType.HASH) },
                        },
                        cancellationToken);
                    await _client.UpdateTimeToLiveAsync(
                        new UpdateTimeToLiveRequest
                        {
                            TableName = _tableName,
                            TimeToLiveSpecification = new TimeToLiveSpecification
                            {
                                AttributeName = "ttl",
                                Enabled = true,
                            },
                        },
                        cancellationToken);
                }
                catch (ResourceInUseException)
                {
                    // Another replica created the table first.
                }
            }

            _tableInitialized = true;
        }
        finally
        {
            _tableGate.Release();
        }
    }

    private static AttributeValue Number(long value) => new() { N = value.ToString(CultureInfo.InvariantCulture) };

    private static long ParseLong(Dictionary<string, AttributeValue> item, string attribute) =>
        item.TryGetValue(attribute, out var value) && long.TryParse(value.N, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
            ? parsed
            : 0;
}
