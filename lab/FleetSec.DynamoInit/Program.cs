using System.Net;
using Amazon;
using Amazon.DynamoDBv2;
using Amazon.Runtime;
using FleetSec.DynamoInit;

var serviceUrl = Environment.GetEnvironmentVariable("DYNAMODB_SERVICE_URL") ?? "http://dynamodb-local:8000";
var region = Environment.GetEnvironmentVariable("AWS_REGION") ?? "us-east-1";
var table = Environment.GetEnvironmentVariable("DYNAMODB_TABLE") ?? "fleetsec-rate-limits";
var ttlAttribute = Environment.GetEnvironmentVariable("DYNAMODB_TTL_ATTRIBUTE") ?? "ttl";

try
{
    using var client = CreateClient(serviceUrl, region);
    var initializer = new DynamoTableInitializer(client, table, ttlAttribute);
    var result = await initializer.EnsureAsync();
    Console.WriteLine(
        "dynamodb.init table={0} result={1} ttl={2}",
        result.TableName,
        result.Created ? "created" : "existing",
        result.TtlEnabledNow ? "enabled" : "already_enabled");
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine(
        "FATAL: DynamoDB table initialization failed for '{0}': {1}: {2}",
        table,
        ex.GetType().Name,
        ex.Message);
    return 1;
}

static AmazonDynamoDBClient CreateClient(string serviceUrl, string region)
{
    var config = new AmazonDynamoDBConfig
    {
        RegionEndpoint = RegionEndpoint.GetBySystemName(region),
        Timeout = TimeSpan.FromSeconds(10),
        MaxErrorRetry = 2,
    };
    config.ServiceURL = serviceUrl;
    var hasEnvCredentials = !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("AWS_ACCESS_KEY_ID"));
    return hasEnvCredentials
        ? new AmazonDynamoDBClient(config)
        : new AmazonDynamoDBClient(new BasicAWSCredentials("local", "local"), config);
}
