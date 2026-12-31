using System.Collections;
using System.Text.Json;
using FleetSec.Api.Secure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;

namespace FleetSec.Api.Secure.Tests;

[CollectionDefinition("console-json", DisableParallelization = true)]
public sealed class ConsoleJsonCollection
{
}

/// <summary>
/// End-to-end JSON console logging tests: the real PiiRedactingLoggerProvider wraps the real
/// ConsoleLoggerProvider with the real JsonConsoleFormatter and the emitted JSON line is inspected.
/// </summary>
[Collection("console-json")]
public class PiiJsonLoggingTests
{
    private const string PiiEmail = "ana.torres@example.test";
    private const string PiiPhone = "+573000000001";
    private const string PiiDocument = "1000000001";
    private const string PiiName = "Ana Torres (ficticio)";
    private const string SafeFallbackMarker = "[REDACTION_FAILED]";

    private static readonly string[] PiiValues = { PiiEmail, PiiPhone, PiiDocument, PiiName };

    private static string RunJsonLog(Action<ILogger> act, string category = "FleetSec.Tests")
    {
        var original = Console.Out;
        var writer = new StringWriter();
        Console.SetOut(writer);
        try
        {
            var services = new ServiceCollection();
            services.AddLogging(builder =>
            {
                builder.SetMinimumLevel(LogLevel.Trace);
                builder.AddJsonConsole(options =>
                {
                    options.IncludeScopes = true;
                    options.TimestampFormat = null;
                });
            });
            using var serviceProvider = services.BuildServiceProvider();
            var options = serviceProvider.GetRequiredService<IOptionsMonitor<ConsoleLoggerOptions>>();
            var formatters = serviceProvider.GetServices<ConsoleFormatter>();
            var inner = new ConsoleLoggerProvider(options, formatters);
            using (var provider = new PiiRedactingLoggerProvider(inner))
            {
                ((ISupportExternalScope)provider).SetScopeProvider(new LoggerExternalScopeProvider());
                var logger = provider.CreateLogger(category);
                act(logger);
            }
        }
        finally
        {
            Console.SetOut(original);
        }

        return writer.ToString();
    }

    private static IReadOnlyList<JsonDocument> ParseLines(string output)
    {
        var documents = new List<JsonDocument>();
        foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            documents.Add(JsonDocument.Parse(line));
        }

        return documents;
    }

    private static JsonElement StateOf(JsonDocument document) =>
        document.RootElement.GetProperty("State");

    private static string StringProperty(JsonElement state, string name) =>
        state.GetProperty(name).GetString() ?? string.Empty;

    private sealed class ThrowingToString
    {
        public override string ToString() => throw new InvalidOperationException("boom " + PiiEmail);
    }

    private sealed class PiiObject
    {
        public override string ToString() => $"payload email={PiiEmail} document={PiiDocument}";
    }

    private sealed class PiiCollection : IEnumerable
    {
        public IEnumerator GetEnumerator()
        {
            yield return PiiEmail;
        }

        public override string ToString() => $"items={PiiEmail}, phone={PiiPhone}";
    }

    private static DefaultHttpContext ContextWith(string path, string query, string routeTemplate)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = path;
        context.Request.QueryString = new QueryString(query);
        var endpoint = new RouteEndpoint(
            _ => Task.CompletedTask,
            RoutePatternFactory.Parse(routeTemplate),
            order: 0,
            metadata: null,
            displayName: "test");
        context.SetEndpoint(endpoint);
        return context;
    }

    private static string QueryFor(string name, string value) =>
        QueryString.Create(new[] { new KeyValuePair<string, string?>(name, value) }).ToString();

    [Fact]
    public void Rule3_event_json_has_structured_properties_and_no_payload_or_concrete_route_id()
    {
        const string concreteId = "424242";
        const string payload = "x' OR 1=1--";
        var output = RunJsonLog(
            logger =>
            {
                var context = ContextWith(
                    "/api/v1/drivers/" + concreteId,
                    QueryFor("q", payload),
                    "/api/v1/drivers/{id:int}");
                SqlInjectionTelemetry.LogRequest(context, logger);
            },
            "FleetSec.Security.SqlInjection");

        var documents = ParseLines(output);
        Assert.NotEmpty(documents);
        Assert.All(documents, document =>
        {
            Assert.Equal(9001, document.RootElement.GetProperty("EventId").GetInt32());
            Assert.Equal("FleetSec.Security.SqlInjection", document.RootElement.GetProperty("Category").GetString());
        });

        var unionEvent = Assert.Single(
            documents,
            document => StringProperty(StateOf(document), "Indicator") == "QUOTE_BOOLEAN");
        var state = StateOf(unionEvent);
        Assert.Equal("QUOTE_BOOLEAN", StringProperty(state, "Indicator"));
        Assert.Equal("/api/v1/drivers/{id:int}", StringProperty(state, "RouteTemplate"));
        Assert.Equal("q", StringProperty(state, "ParameterName"));
        var stateKeys = state.EnumerateObject().Select(property => property.Name).ToHashSet(StringComparer.Ordinal);
        Assert.Equal(
            new HashSet<string>(StringComparer.Ordinal) { "Indicator", "RouteTemplate", "ParameterName", "{OriginalFormat}" },
            stateKeys);
        Assert.Contains(
            "indicator=QUOTE_BOOLEAN",
            unionEvent.RootElement.GetProperty("Message").GetString(),
            StringComparison.Ordinal);

        foreach (var document in documents)
        {
            Assert.DoesNotContain(concreteId, document.RootElement.GetRawText(), StringComparison.Ordinal);
            Assert.DoesNotContain("1=1", document.RootElement.GetRawText(), StringComparison.Ordinal);
            Assert.DoesNotContain("S3cr3t", document.RootElement.GetRawText(), StringComparison.Ordinal);
            Assert.DoesNotContain(payload, document.RootElement.GetRawText(), StringComparison.Ordinal);
        }
    }

    [Fact]
    public void Structured_string_argument_is_redacted_in_state_message_and_line()
    {
        var output = RunJsonLog(logger =>
            logger.LogInformation("driver contact={Contact} document={Document}", PiiEmail, PiiDocument));

        var document = Assert.Single(ParseLines(output));
        var state = StateOf(document);
        Assert.Equal("[REDACTED]", StringProperty(state, "Contact"));
        Assert.Equal("[REDACTED]", StringProperty(state, "Document"));
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Sensitive_keys_with_unmatched_values_are_redacted_in_various_case_forms()
    {
        var state = new List<KeyValuePair<string, object?>>
        {
            new("FullName", "Valor Sin Patron"),
            new("full-name", "Otro Valor Sin Patron"),
            new("FULL_NAME", "Otro Mas"),
            new("E_Mail", "sinpatron"),
            new("E-mail", "sinpatron2"),
            new("DOCUMENT", "abc"),
            new("Phone", "nope"),
            new("plate", "PLT-999"),
            new("driver_id", 7),
        };

        var output = RunJsonLog(logger =>
            logger.Log(LogLevel.Information, new EventId(77), state, null, static (_, _) => "sensitive keys"));

        var document = Assert.Single(ParseLines(output));
        var jsonState = StateOf(document);
        foreach (var property in jsonState.EnumerateObject())
        {
            if (property.Name == "driver_id")
            {
                continue;
            }

            Assert.Equal("[REDACTED]", property.Value.GetString());
        }

        Assert.Equal(7, jsonState.GetProperty("driver_id").GetInt32());
        Assert.DoesNotContain("Valor Sin Patron", document.RootElement.GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain("PLT-999", document.RootElement.GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain("sinpatron", document.RootElement.GetRawText(), StringComparison.Ordinal);
    }

    [Fact]
    public void Cedula_as_number_is_replaced_by_redacted_text_while_safe_numbers_and_bools_stay_native()
    {
        var output = RunJsonLog(logger =>
        {
            logger.LogInformation("doc={DocumentNumber} id={DriverId} active={Active}", 1000000001, 12345, true);
        });

        var document = Assert.Single(ParseLines(output));
        var state = StateOf(document);
        Assert.Equal("[REDACTED]", StringProperty(state, "DocumentNumber"));
        Assert.Equal(JsonValueKind.Number, state.GetProperty("DriverId").ValueKind);
        Assert.Equal(12345, state.GetProperty("DriverId").GetInt32());
        Assert.Equal(JsonValueKind.True, state.GetProperty("Active").ValueKind);
        Assert.DoesNotContain(PiiDocument, document.RootElement.GetRawText(), StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Collection_with_pii_is_converted_and_redacted_never_forwarded_as_object()
    {
        var output = RunJsonLog(logger =>
        {
            logger.LogInformation("list={List} items={Items}", new List<string> { PiiEmail, PiiDocument, PiiPhone }, new PiiCollection());
        });

        var document = Assert.Single(ParseLines(output));
        var state = StateOf(document);
        Assert.Equal(JsonValueKind.String, state.GetProperty("List").ValueKind);
        Assert.Equal(JsonValueKind.String, state.GetProperty("Items").ValueKind);
        Assert.Contains("[REDACTED]", StringProperty(state, "Items"), StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Object_whose_ToString_contains_pii_is_redacted_never_forwarded_as_object()
    {
        var output = RunJsonLog(logger =>
            logger.LogInformation("object={Value}", new PiiObject()));

        var document = Assert.Single(ParseLines(output));
        var state = StateOf(document);
        Assert.Equal(JsonValueKind.String, state.GetProperty("Value").ValueKind);
        Assert.Contains("[REDACTED]", StringProperty(state, "Value"), StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Object_whose_ToString_throws_is_replaced_by_safe_marker_and_event_is_still_emitted()
    {
        var output = RunJsonLog(logger =>
            logger.LogInformation("object={Value} driver={DriverId}", new ThrowingToString(), 9));

        var document = Assert.Single(ParseLines(output));
        var state = StateOf(document);
        Assert.Equal(SafeFallbackMarker, StringProperty(state, "Value"));
        Assert.Equal(9, state.GetProperty("DriverId").GetInt32());
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Structured_template_with_pii_in_original_format_is_redacted()
    {
        var output = RunJsonLog(logger =>
            logger.LogInformation($"payload full_name={PiiName} email={PiiEmail} driver={{DriverId}}", 12));

        var document = Assert.Single(ParseLines(output));
        var state = StateOf(document);
        Assert.Equal(12, state.GetProperty("DriverId").GetInt32());
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Interpolated_message_with_pii_is_redacted()
    {
        var output = RunJsonLog(logger =>
        {
            logger.LogInformation($"driver email={PiiEmail} document={PiiDocument} phone={PiiPhone}");
            logger.LogWarning($"contact full_name={PiiName} plate=PLT-001 email={PiiEmail}");
        });

        var documents = ParseLines(output);
        Assert.Equal(2, documents.Count);
        Assert.All(documents, AssertNoPiiInJsonLine);
        Assert.All(documents, document =>
        {
            Assert.Equal(JsonValueKind.Object, StateOf(document).ValueKind);
        });
    }

    [Fact]
    public void Exception_with_pii_is_redacted()
    {
        var output = RunJsonLog(logger =>
            logger.LogError(
                new InvalidOperationException("failure email=" + PiiEmail + " document=" + PiiDocument),
                "operation failed driver={DriverId}",
                3));

        var document = Assert.Single(ParseLines(output));
        var exceptionText = document.RootElement.GetProperty("Exception").GetString() ?? string.Empty;
        Assert.Contains("[REDACTED]", exceptionText, StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Structured_and_plain_text_scopes_are_sanitized_in_json()
    {
        var output = RunJsonLog(logger =>
        {
            using (logger.BeginScope(new Dictionary<string, object?>
                   {
                       ["Email"] = PiiEmail,
                       ["contact"] = PiiEmail,
                       ["Document"] = "unmatched-doc",
                       ["collection"] = new PiiCollection(),
                       ["driver_id"] = 7,
                   }))
            using (logger.BeginScope($"plain scope email={PiiEmail} phone={PiiPhone}"))
            {
                logger.LogInformation("inside scope");
            }
        });

        var document = Assert.Single(ParseLines(output));
        var raw = document.RootElement.GetRawText();
        Assert.Contains("\"Scopes\"", raw, StringComparison.Ordinal);
        Assert.Contains("\"driver_id\":7", raw, StringComparison.Ordinal);
        Assert.Contains("\"Email\":\"[REDACTED]\"", raw, StringComparison.Ordinal);
        Assert.Contains("\"Document\":\"[REDACTED]\"", raw, StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
    }

    private static void AssertNoPiiInJsonLine(JsonDocument document)
    {
        var raw = document.RootElement.GetRawText();
        foreach (var value in PiiValues)
        {
            Assert.DoesNotContain(value, raw, StringComparison.Ordinal);
        }

        if (document.RootElement.TryGetProperty("State", out var state) &&
            state.TryGetProperty("State.Message", out var stateMessage))
        {
            foreach (var value in PiiValues)
            {
                Assert.DoesNotContain(value, stateMessage.GetString() ?? string.Empty, StringComparison.Ordinal);
            }
        }
    }
}
