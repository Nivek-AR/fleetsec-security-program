using System.Reflection;
using Amazon.DynamoDBv2;
using Amazon.DynamoDBv2.Model;
using FleetSec.DynamoInit;

namespace FleetSec.Api.Secure.Tests;

public class DynamoInitTests
{
    private class FakeInitDynamo : DispatchProxy
    {
        public bool TableExists { get; set; }
        public string TableStatus { get; set; } = "ACTIVE";
        public string TtlStatus { get; set; } = "DISABLED";
        public bool CreateRacesWithAnotherInitializer { get; set; }
        public int CreateCalls { get; private set; }
        public int UpdateTtlCalls { get; private set; }
        public List<string> Calls { get; } = new();

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            var name = targetMethod!.Name;
            Calls.Add(name);
            switch (name)
            {
                case nameof(IAmazonDynamoDB.DescribeTableAsync):
                    if (!TableExists)
                    {
                        return Task.FromException<DescribeTableResponse>(new ResourceNotFoundException("missing table"));
                    }

                    return Task.FromResult(new DescribeTableResponse
                    {
                        Table = new TableDescription { TableName = "fleetsec-test", TableStatus = TableStatus },
                    });
                case nameof(IAmazonDynamoDB.CreateTableAsync):
                    CreateCalls++;
                    if (TableExists || CreateRacesWithAnotherInitializer)
                    {
                        if (CreateRacesWithAnotherInitializer && !TableExists)
                        {
                            TableExists = true;
                            TableStatus = "ACTIVE";
                        }

                        return Task.FromException<CreateTableResponse>(new ResourceInUseException("already exists"));
                    }

                    TableExists = true;
                    TableStatus = "ACTIVE";
                    return Task.FromResult(new CreateTableResponse
                    {
                        TableDescription = new TableDescription { TableName = "fleetsec-test", TableStatus = TableStatus },
                    });
                case nameof(IAmazonDynamoDB.DescribeTimeToLiveAsync):
                    return Task.FromResult(new DescribeTimeToLiveResponse
                    {
                        TimeToLiveDescription = new TimeToLiveDescription { TimeToLiveStatus = TtlStatus },
                    });
                case nameof(IAmazonDynamoDB.UpdateTimeToLiveAsync):
                    UpdateTtlCalls++;
                    var request = (UpdateTimeToLiveRequest)args![0]!;
                    if (request.TimeToLiveSpecification.Enabled == true && request.TimeToLiveSpecification.AttributeName == "ttl")
                    {
                        TtlStatus = "ENABLED";
                    }

                    return Task.FromResult(new UpdateTimeToLiveResponse
                    {
                        TimeToLiveSpecification = request.TimeToLiveSpecification,
                    });
                default:
                    throw new InvalidOperationException($"Unexpected DynamoDB call in initializer test: {name}");
            }
        }
    }

    [Fact]
    public async Task Initializer_creates_missing_table_and_ttl_then_second_run_is_idempotent()
    {
        var proxy = DispatchProxy.Create<IAmazonDynamoDB, FakeInitDynamo>();
        var fake = (FakeInitDynamo)(object)proxy;
        var initializer = new DynamoTableInitializer(proxy, "fleetsec-test", "ttl");

        var first = await initializer.EnsureAsync();
        var second = await initializer.EnsureAsync();

        Assert.Equal(new TableInitializationResult("fleetsec-test", Created: true, TtlEnabledNow: true), first);
        Assert.Equal(new TableInitializationResult("fleetsec-test", Created: false, TtlEnabledNow: false), second);
        Assert.Equal(1, fake.CreateCalls);
        Assert.Equal(1, fake.UpdateTtlCalls);
        Assert.Equal("ENABLED", fake.TtlStatus);
    }

    [Fact]
    public async Task Initializer_succeeds_when_another_replica_creates_the_table_concurrently()
    {
        var proxy = DispatchProxy.Create<IAmazonDynamoDB, FakeInitDynamo>();
        var fake = (FakeInitDynamo)(object)proxy;
        fake.CreateRacesWithAnotherInitializer = true;
        var initializer = new DynamoTableInitializer(proxy, "fleetsec-test", "ttl");

        var result = await initializer.EnsureAsync();

        Assert.False(result.Created);
        Assert.True(result.TtlEnabledNow);
        Assert.Equal(1, fake.CreateCalls);
        Assert.Equal(1, fake.UpdateTtlCalls);
    }
}
