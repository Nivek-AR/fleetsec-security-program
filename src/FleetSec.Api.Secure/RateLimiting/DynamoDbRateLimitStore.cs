using System.Globalization;
using Amazon;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using Amazon.Runtime;

namespace FleetSec.Api.Secure.RateLimiting;

/// <summary>
/// DynamoDB rate-limit store (one item per key, partition key <c>pk</c>) used by Secure in AWS so
/// every task replica shares the counters. Each item carries a <c>ttl</c> attribute (epoch seconds)
/// for asynchronous storage cleanup, and the state itself expires logically by window/block and
/// strikes regardless of whether the TTL sweeper has deleted the item. Writes are conditional on
/// the previous values, so concurrent replicas cannot lose increments. The table and its TTL are
/// provisioned externally (idempotent lab initializer or Terraform); this store only performs data
/// operations: GetItem, PutItem and DeleteItem on the configured table.
/// </summary>
public sealed class DynamoDbRateLimitStore : IRateLimitOperationSource, IDisposable
{
    private const int MaxWriteAttempts = 6;

    private readonly IAmazonDynamoDB _client;
    private readonly string _tableName;
    private readonly TimeProvider _time;
    private readonly bool _ownsClient;
    private IRateLimitOperationObserver? _operationObserver;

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
        var state = await ReadStateAsync(key, cancellationToken);
        var nowMs = _time.GetUtcNow().ToUnixTimeMilliseconds();
        return RateLimitMath.Peek(state, nowMs, rule).Decision;
    }

    public async Task ResetAsync(string key, CancellationToken cancellationToken = default)
    {
        await ObserveAsync(
            RateLimitDataOperation.Delete,
            async token =>
            {
                await _client.DeleteItemAsync(
                    new DeleteItemRequest
                    {
                        TableName = _tableName,
                        Key = new Dictionary<string, AttributeValue> { ["pk"] = new() { S = key } },
                    },
                    token);
                return true;
            },
            cancellationToken);
    }

    void IRateLimitOperationSource.AttachOperationObserver(IRateLimitOperationObserver? observer) =>
        Volatile.Write(ref _operationObserver, observer);

    async Task IRateLimitOperationSource.ProbeReadAsync(string key, CancellationToken cancellationToken)
    {
        await _client.GetItemAsync(
            new GetItemRequest
            {
                TableName = _tableName,
                Key = new Dictionary<string, AttributeValue> { ["pk"] = new() { S = key } },
                ConsistentRead = true,
            },
            cancellationToken);
    }

    async Task IRateLimitOperationSource.ProbeWriteAsync(
        string key,
        string owner,
        long ttlEpochSeconds,
        CancellationToken cancellationToken)
    {
        try
        {
            await _client.PutItemAsync(
                new PutItemRequest
                {
                    TableName = _tableName,
                    Item = new Dictionary<string, AttributeValue>
                    {
                        ["pk"] = new() { S = key },
                        ["probeOwner"] = new() { S = owner },
                        ["ttl"] = Number(ttlEpochSeconds),
                    },
                    ConditionExpression = "attribute_not_exists(pk) OR #probeOwner = :probeOwner",
                    ExpressionAttributeNames = new Dictionary<string, string> { ["#probeOwner"] = "probeOwner" },
                    ExpressionAttributeValues = new Dictionary<string, AttributeValue> { [":probeOwner"] = new() { S = owner } },
                },
                cancellationToken);
        }
        catch (ConditionalCheckFailedException)
        {
            // The condition failed but the request was authorized and reached the service.
        }
    }

    async Task IRateLimitOperationSource.ProbeDeleteAsync(
        string key,
        string owner,
        CancellationToken cancellationToken)
    {
        try
        {
            await _client.DeleteItemAsync(
                new DeleteItemRequest
                {
                    TableName = _tableName,
                    Key = new Dictionary<string, AttributeValue> { ["pk"] = new() { S = key } },
                    ConditionExpression = "attribute_exists(pk) AND #probeOwner = :probeOwner",
                    ExpressionAttributeNames = new Dictionary<string, string> { ["#probeOwner"] = "probeOwner" },
                    ExpressionAttributeValues = new Dictionary<string, AttributeValue> { [":probeOwner"] = new() { S = owner } },
                },
                cancellationToken);
        }
        catch (ConditionalCheckFailedException)
        {
            // A conditional delete that is not satisfied still proves DeleteItem authorization.
        }
    }

    /// <summary>Raw item as stored (used by tests to assert the TTL attribute).</summary>
    public async Task<Dictionary<string, AttributeValue>?> GetRawItemAsync(string key, CancellationToken cancellationToken = default)
    {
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
        if (_ownsClient)
        {
            _client.Dispose();
        }
    }

    private async Task<RateLimitCounterState?> ReadStateAsync(string key, CancellationToken cancellationToken)
    {
        var response = await ObserveAsync(
            RateLimitDataOperation.Read,
            token => _client.GetItemAsync(
                new GetItemRequest
                {
                    TableName = _tableName,
                    Key = new Dictionary<string, AttributeValue> { ["pk"] = new() { S = key } },
                    ConsistentRead = true,
                },
                token),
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
            await ObserveAsync(
                RateLimitDataOperation.Write,
                async token => { await _client.PutItemAsync(request, token); return true; },
                cancellationToken);
            return true;
        }
        catch (ConditionalCheckFailedException)
        {
            return false;
        }
    }

    private async Task<T> ObserveAsync<T>(
        RateLimitDataOperation operation,
        Func<CancellationToken, Task<T>> call,
        CancellationToken cancellationToken)
    {
        var observer = Volatile.Read(ref _operationObserver);
        var ticket = observer?.BeginOperation(operation);
        try
        {
            var result = await call(cancellationToken);
            if (observer is not null && ticket is not null)
            {
                observer.CompleteOperation(operation, ticket.Value);
            }

            return result;
        }
        catch (ConditionalCheckFailedException) when (operation == RateLimitDataOperation.Write)
        {
            if (observer is not null && ticket is not null)
            {
                observer.CompleteOperation(operation, ticket.Value);
            }

            throw;
        }
        catch (Exception exception)
        {
            if (observer is not null && ticket is not null)
            {
                observer.CompleteOperation(operation, ticket.Value, exception);
            }

            throw;
        }
    }

    private static AttributeValue Number(long value) => new() { N = value.ToString(CultureInfo.InvariantCulture) };

    private static long ParseLong(Dictionary<string, AttributeValue> item, string attribute) =>
        item.TryGetValue(attribute, out var value) && long.TryParse(value.N, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed)
            ? parsed
            : 0;
}
