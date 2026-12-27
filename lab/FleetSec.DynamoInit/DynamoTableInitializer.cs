using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;

namespace FleetSec.DynamoInit;

public sealed record TableInitializationResult(string TableName, bool Created, bool TtlEnabledNow);

/// <summary>
/// Idempotent provisioning job for the rate-limit table: creates it with a string partition key
/// <c>pk</c> when missing and enables TTL on the configured attribute. The application itself never
/// performs these administrative operations; in AWS Terraform provisions the same resources.
/// </summary>
public sealed class DynamoTableInitializer
{
    private readonly IAmazonDynamoDB _client;
    private readonly string _tableName;
    private readonly string _ttlAttribute;
    private readonly TimeProvider _time;
    private readonly TimeSpan _activationTimeout;
    private readonly TimeSpan _pollInterval;

    public DynamoTableInitializer(
        IAmazonDynamoDB client,
        string tableName,
        string ttlAttribute = "ttl",
        TimeProvider? timeProvider = null,
        TimeSpan? activationTimeout = null,
        TimeSpan? pollInterval = null)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        if (string.IsNullOrWhiteSpace(tableName))
        {
            throw new ArgumentException("Table name is required.", nameof(tableName));
        }

        if (string.IsNullOrWhiteSpace(ttlAttribute))
        {
            throw new ArgumentException("TTL attribute name is required.", nameof(ttlAttribute));
        }

        _tableName = tableName;
        _ttlAttribute = ttlAttribute;
        _time = timeProvider ?? TimeProvider.System;
        _activationTimeout = activationTimeout ?? TimeSpan.FromSeconds(30);
        _pollInterval = pollInterval ?? TimeSpan.FromMilliseconds(200);
    }

    public async Task<TableInitializationResult> EnsureAsync(CancellationToken cancellationToken = default)
    {
        var created = false;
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
                created = true;
            }
            catch (ResourceInUseException)
            {
                // Another initializer replica created the table first; idempotent success.
            }
        }

        await WaitUntilActiveAsync(cancellationToken);

        var ttlDescription = await _client.DescribeTimeToLiveAsync(
            new DescribeTimeToLiveRequest { TableName = _tableName },
            cancellationToken);
        var ttlEnabledNow = false;
        if (!string.Equals(
                ttlDescription.TimeToLiveDescription?.TimeToLiveStatus,
                TimeToLiveStatus.ENABLED,
                StringComparison.Ordinal))
        {
            await _client.UpdateTimeToLiveAsync(
                new UpdateTimeToLiveRequest
                {
                    TableName = _tableName,
                    TimeToLiveSpecification = new TimeToLiveSpecification
                    {
                        AttributeName = _ttlAttribute,
                        Enabled = true,
                    },
                },
                cancellationToken);
            ttlEnabledNow = true;
        }

        return new TableInitializationResult(_tableName, created, ttlEnabledNow);
    }

    private async Task WaitUntilActiveAsync(CancellationToken cancellationToken)
    {
        var deadline = _time.GetUtcNow() + _activationTimeout;
        while (true)
        {
            var description = await _client.DescribeTableAsync(_tableName, cancellationToken);
            if (string.Equals(description.Table?.TableStatus, TableStatus.ACTIVE, StringComparison.Ordinal))
            {
                return;
            }

            if (_time.GetUtcNow() >= deadline)
            {
                throw new InvalidOperationException(
                    $"DynamoDB table '{_tableName}' did not become ACTIVE within {_activationTimeout.TotalSeconds:0.#} s " +
                    $"(last status: {description.Table?.TableStatus ?? "unknown"}).");
            }

            await Task.Delay(_pollInterval, _time, cancellationToken);
        }
    }
}
