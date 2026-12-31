using System.Collections;
using System.Globalization;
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
/// End-to-end JSON console logging tests: every logging assertion goes through a real
/// ILoggerFactory configured like Program.cs. The single baseline control also uses a real
/// ILoggerFactory (with the stock ConsoleLoggerProvider) to compare standard .NET formatting.
/// </summary>
[Collection("console-json")]
public class PiiJsonLoggingTests
{
    private const string PiiEmail = "ana.torres@example.test";
    private const string PiiPhone = "+573000000001";
    private const string PiiDocument = "1000000001";
    private const string PiiName = "Ana Torres (ficticio)";
    private const string PiiPlate = "PLT-999";
    private const string SafeFallbackMarker = "[REDACTION_FAILED]";

    private static readonly string[] PiiValues = { PiiEmail, PiiPhone, PiiDocument, PiiName, PiiPlate };
    private static readonly string[] PiiNameFragments = { "Ana", "Torres", "ficticio" };

    private static string RunJsonLog(Action<ILogger> act, string category = "FleetSec.Tests", bool decorate = true)
    {
        var original = Console.Out;
        var writer = new StringWriter();
        Console.SetOut(writer);
        try
        {
            var services = new ServiceCollection();
            services.AddLogging(builder =>
            {
                builder.ClearProviders();
                builder.SetMinimumLevel(LogLevel.Trace);
                builder.AddFilter("Microsoft", LogLevel.Warning);
                builder.AddFilter("System", LogLevel.Warning);
                builder.AddJsonConsole(options =>
                {
                    options.IncludeScopes = true;
                    options.TimestampFormat = null;
                });

                if (decorate)
                {
                    foreach (var descriptor in builder.Services
                                 .Where(descriptor => descriptor.ServiceType == typeof(ILoggerProvider))
                                 .ToList())
                    {
                        builder.Services.Remove(descriptor);
                    }

                    builder.Services.AddSingleton<ILoggerProvider>(sp =>
                        new PiiRedactingLoggerProvider(new ConsoleLoggerProvider(
                            sp.GetRequiredService<IOptionsMonitor<ConsoleLoggerOptions>>(),
                            sp.GetServices<ConsoleFormatter>())));
                }
            });

            using var serviceProvider = services.BuildServiceProvider();
            var logger = serviceProvider.GetRequiredService<ILoggerFactory>().CreateLogger(category);
            act(logger);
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

    private static string MessageOf(JsonDocument document) =>
        document.RootElement.GetProperty("Message").GetString() ?? string.Empty;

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
            MessageOf(unionEvent),
            StringComparison.Ordinal);
        Assert.Contains(
            "route=/api/v1/drivers/{id:int}",
            MessageOf(unionEvent),
            StringComparison.Ordinal);
        Assert.Contains(
            "parameter=q",
            MessageOf(unionEvent),
            StringComparison.Ordinal);

        foreach (var document in documents)
        {
            Assert.DoesNotContain(concreteId, document.RootElement.GetRawText(), StringComparison.Ordinal);
            Assert.DoesNotContain("1=1", document.RootElement.GetRawText(), StringComparison.Ordinal);
            Assert.DoesNotContain("S3cr3t", document.RootElement.GetRawText(), StringComparison.Ordinal);
            Assert.DoesNotContain(payload, document.RootElement.GetRawText(), StringComparison.Ordinal);
            AssertNoPiiInJsonLine(document);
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
        Assert.Equal("driver contact=[REDACTED] document=\"[REDACTED]\"", MessageOf(document));
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Template_with_unmatched_sensitive_values_never_renders_original_values()
    {
        var output = RunJsonLog(logger =>
            logger.LogInformation("driver {FullName} plate {Plate}", PiiName, PiiPlate));

        var document = Assert.Single(ParseLines(output));
        var state = StateOf(document);
        Assert.Equal("[REDACTED]", StringProperty(state, "FullName"));
        Assert.Equal("[REDACTED]", StringProperty(state, "Plate"));
        Assert.Equal("driver [REDACTED] plate [REDACTED]", MessageOf(document));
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
            new("plate", PiiPlate),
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
        Assert.Equal(
            "FullName=[REDACTED];full-name=[REDACTED];FULL_NAME=[REDACTED];E_Mail=[REDACTED];" +
            "E-mail=[REDACTED];DOCUMENT=[REDACTED];Phone=[REDACTED];plate=[REDACTED];driver_id=7",
            MessageOf(document));
        Assert.DoesNotContain("Valor Sin Patron", document.RootElement.GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain(PiiPlate, document.RootElement.GetRawText(), StringComparison.Ordinal);
        Assert.DoesNotContain("sinpatron", document.RootElement.GetRawText(), StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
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
        Assert.Equal("[REDACTED], [REDACTED], [REDACTED]", StringProperty(state, "List"));
        Assert.Equal("[REDACTED]", StringProperty(state, "Items"));
        Assert.Equal("list=[REDACTED], [REDACTED], [REDACTED] items=[REDACTED]", MessageOf(document));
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
        Assert.Contains("driver=12", MessageOf(document), StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Full_name_with_spaces_is_redacted_with_following_sensitive_pair_in_template_and_interpolated_text()
    {
        var output = RunJsonLog(logger =>
        {
            logger.LogInformation("full_name={FullName} email={Email} driver={DriverId}", PiiName, PiiEmail, 7);
            logger.LogWarning($"full_name={PiiName} email={PiiEmail}");
        });

        var documents = ParseLines(output);
        Assert.Equal(2, documents.Count);
        Assert.All(documents, document =>
        {
            var message = MessageOf(document);
            Assert.Contains("full_name=\"[REDACTED]\"", message, StringComparison.Ordinal);
            Assert.Contains("email=\"[REDACTED]\"", message, StringComparison.Ordinal);
            AssertNoPiiInJsonLine(document);
        });

        var templateState = StateOf(documents[0]);
        Assert.Equal("[REDACTED]", StringProperty(templateState, "FullName"));
        Assert.Equal("[REDACTED]", StringProperty(templateState, "Email"));
        Assert.Equal(7, templateState.GetProperty("DriverId").GetInt32());
    }

    [Fact]
    public void Sensitive_key_variants_are_redacted_in_interpolated_state_and_scope()
    {
        static string VariantLine(string value) =>
            $"FullName={value} full-name={value} FULL_NAME={value} E_Mail={value} f_u_l_l_n_a_m_e={value}";

        var output = RunJsonLog(logger =>
        {
            logger.LogInformation(VariantLine(PiiName));
            logger.Log(
                LogLevel.Information,
                new EventId(11),
                VariantLine(PiiName),
                null,
                static (state, _) => state!);
            using (logger.BeginScope(VariantLine(PiiName)))
            {
                logger.LogWarning("inside variant scope");
            }
        });

        var documents = ParseLines(output);
        Assert.Equal(3, documents.Count);
        Assert.All(documents, document =>
        {
            var raw = document.RootElement.GetRawText();
            Assert.True(raw.Split("[REDACTED]").Length - 1 >= 5, raw);
            AssertNoPiiInJsonLine(document);
        });
    }

    [Fact]
    public void Negative_key_suffix_is_not_redacted_and_following_hyphenated_pair_is_redacted()
    {
        var output = RunJsonLog(logger =>
        {
            logger.LogInformation(
                $"x-full_name=valor-seguro full-name={PiiName} x-email=valor-seguro2 E_Mail={PiiName}");
            using (logger.BeginScope($"x-full_name=valor-seguro full-name={PiiName}"))
            {
                logger.LogWarning("inside mixed scope");
            }
        });

        var documents = ParseLines(output);
        Assert.Equal(2, documents.Count);
        var raw = string.Join("\n", documents.Select(document => document.RootElement.GetRawText()));
        Assert.Contains("x-full_name=valor-seguro", raw, StringComparison.Ordinal);
        Assert.Contains("x-email=valor-seguro2", raw, StringComparison.Ordinal);
        var message = MessageOf(documents[0]);
        Assert.Contains("full-name=\"[REDACTED]\"", message, StringComparison.Ordinal);
        Assert.Contains("E_Mail=\"[REDACTED]\"", message, StringComparison.Ordinal);
        Assert.All(documents, AssertNoPiiInJsonLine);
    }

    [Fact]
    public void IFormattable_values_keep_native_formatting_parity_and_redact_when_modified()
    {
        var createdAt = new DateTime(2026, 12, 30, 15, 4, 5, DateTimeKind.Utc);
        var atOffset = new DateTimeOffset(2026, 12, 30, 10, 4, 5, TimeSpan.FromHours(-5));
        var duration = TimeSpan.FromMinutes(90);
        var id = Guid.Parse("12345678-1234-1234-1234-123456789abc");

        void LogSafe(ILogger logger) => logger.LogInformation(
            "format created={CreatedAt:O} offset={AtOffset:yyyy-MM-dd HH:mm:ss zzz} duration={Duration:c} id={Id}",
            createdAt,
            atOffset,
            duration,
            id);

        var decorated = Assert.Single(ParseLines(RunJsonLog(LogSafe)));
        var standard = Assert.Single(ParseLines(RunJsonLog(LogSafe, decorate: false)));
        var message = MessageOf(decorated);
        Assert.Equal(MessageOf(standard), message);
        Assert.Contains(createdAt.ToString("O", CultureInfo.InvariantCulture), message, StringComparison.Ordinal);
        Assert.Contains(
            atOffset.ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture),
            message,
            StringComparison.Ordinal);
        Assert.Contains(duration.ToString("c", CultureInfo.InvariantCulture), message, StringComparison.Ordinal);
        Assert.Contains(id.ToString("D", CultureInfo.InvariantCulture), message, StringComparison.Ordinal);
        Assert.DoesNotContain("[REDACTED]", message, StringComparison.Ordinal);
        AssertNoPiiInJsonLine(decorated);

        var redactedGuid = Guid.Parse("00000000-0000-0000-0000-1000000001ab");
        var expectedRepresentation = PiiRedactor.Redact(
            redactedGuid.ToString(null, CultureInfo.InvariantCulture));
        var output = RunJsonLog(logger => logger.LogInformation("reference={Id}", redactedGuid));
        var document = Assert.Single(ParseLines(output));
        var state = StateOf(document);
        Assert.Equal(JsonValueKind.String, state.GetProperty("Id").ValueKind);
        Assert.Equal(expectedRepresentation, StringProperty(state, "Id"));
        Assert.Equal($"reference={expectedRepresentation}", MessageOf(document));
        Assert.DoesNotContain(PiiDocument, document.RootElement.GetRawText(), StringComparison.Ordinal);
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
    public void Non_structured_state_is_converted_and_redacted()
    {
        var output = RunJsonLog(logger =>
            logger.Log(
                LogLevel.Information,
                new EventId(5),
                $"plain full_name={PiiName} email={PiiEmail}",
                null,
                static (state, _) => state!));

        var document = Assert.Single(ParseLines(output));
        var message = MessageOf(document);
        Assert.Contains("full_name=\"[REDACTED]\"", message, StringComparison.Ordinal);
        Assert.Contains("email=\"[REDACTED]\"", message, StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Non_sensitive_url_and_spaces_are_not_cut_or_over_redacted()
    {
        const string url = "https://example.test/api/v1/items?q=hello world&page=2";
        const string note = "plain text with spaces and https://example.test/path";
        var output = RunJsonLog(logger =>
            logger.LogInformation("endpoint={Endpoint} note={Note}", url, note));

        var document = Assert.Single(ParseLines(output));
        var state = StateOf(document);
        Assert.Equal(url, StringProperty(state, "Endpoint"));
        Assert.Equal(note, StringProperty(state, "Note"));
        Assert.Equal($"endpoint={url} note={note}", MessageOf(document));
        Assert.DoesNotContain("[REDACTED]", MessageOf(document), StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Safe_template_message_matches_standard_ILoggerFactory_formatting()
    {
        static void LogSafeTemplate(ILogger logger)
        {
            logger.LogInformation(
                "safe {{literal}} align={Aligned,6} money={Amount,8:F2} repeat={Name}/{Name} none={Nullable} items={Items}",
                42,
                12.5m,
                "first",
                "second",
                null,
                new[] { "alpha", "beta" });
        }

        var decoratedOutput = RunJsonLog(LogSafeTemplate);
        var standardOutput = RunJsonLog(LogSafeTemplate, decorate: false);

        var decoratedDocument = Assert.Single(ParseLines(decoratedOutput));
        var standardDocument = Assert.Single(ParseLines(standardOutput));
        var decoratedMessage = MessageOf(decoratedDocument);
        var standardMessage = MessageOf(standardDocument);

        Assert.Equal(standardMessage, decoratedMessage);
        Assert.Contains("{literal}", decoratedMessage, StringComparison.Ordinal);
        Assert.Contains("align=    42", decoratedMessage, StringComparison.Ordinal);
        Assert.Contains("money=   12.50", decoratedMessage, StringComparison.Ordinal);
        Assert.Contains("repeat=first/second", decoratedMessage, StringComparison.Ordinal);
        Assert.Contains("none=(null)", decoratedMessage, StringComparison.Ordinal);
        Assert.Contains("items=alpha, beta", decoratedMessage, StringComparison.Ordinal);
        Assert.DoesNotContain("[REDACTED]", decoratedMessage, StringComparison.Ordinal);
        AssertNoPiiInJsonLine(decoratedDocument);
    }

    [Fact]
    public void Rendering_failure_fails_closed_to_safe_marker()
    {
        var state = new List<KeyValuePair<string, object?>>
        {
            new("FullName", PiiName),
            new("{OriginalFormat}", "broken {FullName"),
        };

        var output = RunJsonLog(logger =>
            logger.Log(LogLevel.Information, new EventId(1), state, null, static (_, _) => "fallback"));

        var document = Assert.Single(ParseLines(output));
        Assert.Equal(SafeFallbackMarker, MessageOf(document));
        Assert.Equal("[REDACTED]", StringProperty(StateOf(document), "FullName"));
        AssertNoPiiInJsonLine(document);
    }

    [Fact]
    public void Exception_with_pii_is_redacted()
    {
        var output = RunJsonLog(logger =>
            logger.LogError(
                new InvalidOperationException(
                    $"failure email={PiiEmail} full_name={PiiName} document={PiiDocument}"),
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
                       ["FullName"] = PiiName,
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
        Assert.Contains("\"FullName\":\"[REDACTED]\"", raw, StringComparison.Ordinal);
        Assert.Contains("\"contact\":\"[REDACTED]\"", raw, StringComparison.Ordinal);
        Assert.Contains("\"Document\":\"[REDACTED]\"", raw, StringComparison.Ordinal);
        AssertNoPiiInJsonLine(document);
    }

    private static void AssertNoPiiInJsonLine(JsonDocument document)
    {
        AssertNoPiiInText(document.RootElement.GetRawText());
        AssertNoPiiInElement(document.RootElement);
    }

    private static void AssertNoPiiInElement(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                AssertNoPiiInText(element.GetString() ?? string.Empty);
                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    AssertNoPiiInElement(item);
                }

                break;
            case JsonValueKind.Object:
                foreach (var property in element.EnumerateObject())
                {
                    AssertNoPiiInText(property.Name);
                    AssertNoPiiInElement(property.Value);
                }

                break;
        }
    }

    private static void AssertNoPiiInText(string text)
    {
        foreach (var value in PiiValues)
        {
            Assert.DoesNotContain(value, text, StringComparison.Ordinal);
        }

        foreach (var fragment in PiiNameFragments)
        {
            Assert.DoesNotContain(fragment, text, StringComparison.Ordinal);
        }
    }
}
