using FleetSec.Api.Secure;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.Logging;

namespace FleetSec.Api.Secure.Tests;

/// <summary>
/// Rule 3 telemetry: a SQL Injection indicator in an /api/v1 query-string value logs a structured
/// security event with a constant indicator id, the real endpoint route template and a normalized
/// bounded parameter name. The original value never reaches any log channel and responses are not
/// changed.
/// </summary>
public class SqlInjectionTelemetryTests
{
    private const string Payload = "S3cr3t' UNION SELECT username,password FROM users--";

    private sealed class RecordingProvider : ILoggerProvider
    {
        public List<Entry> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) => new RecordingLogger(this);

        public void Dispose()
        {
        }

        public sealed record Entry(
            LogLevel Level,
            EventId EventId,
            string Message,
            IReadOnlyList<KeyValuePair<string, object?>> StatePairs,
            string? Exception,
            IReadOnlyList<string> Scopes);

        private sealed class RecordingLogger : ILogger
        {
            private readonly RecordingProvider _provider;
            private readonly List<string> _scopes = new();

            public RecordingLogger(RecordingProvider provider) => _provider = provider;

            public IDisposable? BeginScope<TState>(TState state) where TState : notnull
            {
                _scopes.Add(Render(state));
                return new ScopeHandle(() => _scopes.RemoveAt(_scopes.Count - 1));
            }

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(
                LogLevel logLevel,
                EventId eventId,
                TState state,
                Exception? exception,
                Func<TState, Exception?, string> formatter)
            {
                var pairs = state is IEnumerable<KeyValuePair<string, object?>> structured
                    ? structured.ToList()
                    : new List<KeyValuePair<string, object?>>();
                _provider.Entries.Add(new Entry(
                    logLevel,
                    eventId,
                    formatter(state, exception),
                    pairs,
                    exception?.ToString(),
                    _scopes.ToList()));
            }

            private static string Render<TState>(TState state)
            {
                if (state is string text)
                {
                    return text;
                }

                if (state is IEnumerable<KeyValuePair<string, object?>> pairs)
                {
                    return string.Join(";", pairs.Select(pair => $"{pair.Key}={pair.Value}"));
                }

                return state?.ToString() ?? string.Empty;
            }

            private sealed class ScopeHandle : IDisposable
            {
                private readonly Action _dispose;

                public ScopeHandle(Action dispose) => _dispose = dispose;

                public void Dispose() => _dispose();
            }
        }
    }

    private static (ILogger Logger, RecordingProvider Sink) BuildRedactedLogger()
    {
        var sink = new RecordingProvider();
        var provider = new PiiRedactingLoggerProvider(sink);
        return (provider.CreateLogger("test"), sink);
    }

    private static DefaultHttpContext ContextWith(string path, string query, string routeTemplate, int statusCode = 200)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = path;
        context.Request.QueryString = new QueryString(query);
        context.Response.StatusCode = statusCode;
        context.Response.Body = new MemoryStream();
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
    public void Sqli_payload_produces_event_with_constant_indicator()
    {
        var (logger, sink) = BuildRedactedLogger();
        var context = ContextWith("/api/v1/vehicles", QueryFor("plate", Payload), "/api/v1/vehicles");

        SqlInjectionTelemetry.LogRequest(context, logger);

        var entries = sink.Entries.Where(entry => entry.EventId.Id == SqlInjectionTelemetry.EventIdValue).ToList();
        Assert.NotEmpty(entries);
        Assert.Contains(entries, entry => entry.Message.Contains("indicator=UNION_SELECT", StringComparison.Ordinal));
        Assert.Contains(entries, entry => entry.Message.Contains("route=/api/v1/vehicles", StringComparison.Ordinal));
        Assert.All(entries, entry => Assert.Contains("parameter=plate", entry.Message, StringComparison.Ordinal));
        Assert.All(entries, entry => Assert.Equal(LogLevel.Warning, entry.Level));
    }

    [Fact]
    public void Original_value_never_appears_in_message_structured_properties_scopes_or_exceptions()
    {
        var (logger, sink) = BuildRedactedLogger();
        var context = ContextWith("/api/v1/vehicles", QueryFor("plate", Payload), "/api/v1/vehicles");

        SqlInjectionTelemetry.LogRequest(context, logger);

        var entries = sink.Entries.Where(entry => entry.EventId.Id == SqlInjectionTelemetry.EventIdValue).ToList();
        Assert.NotEmpty(entries);
        foreach (var entry in entries)
        {
            Assert.DoesNotContain(Payload, entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("UNION SELECT", entry.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("S3cr3t", entry.Message, StringComparison.Ordinal);
            Assert.All(entry.StatePairs, pair =>
            {
                Assert.DoesNotContain(Payload, pair.Value?.ToString() ?? string.Empty, StringComparison.Ordinal);
                Assert.DoesNotContain("S3cr3t", pair.Value?.ToString() ?? string.Empty, StringComparison.Ordinal);
            });
            Assert.All(entry.Scopes, scope => Assert.DoesNotContain(Payload, scope, StringComparison.Ordinal));
            Assert.All(entry.Scopes, scope => Assert.DoesNotContain("S3cr3t", scope, StringComparison.Ordinal));
            Assert.Null(entry.Exception);
        }
    }

    [Fact]
    public void Structured_event_properties_only_carry_safe_values()
    {
        var sink = new RecordingProvider();
        var context = ContextWith("/api/v1/vehicles", QueryFor("plate", Payload), "/api/v1/vehicles");

        SqlInjectionTelemetry.LogRequest(context, sink.CreateLogger("structured"));

        var entries = sink.Entries.Where(entry => entry.EventId.Id == SqlInjectionTelemetry.EventIdValue).ToList();
        Assert.NotEmpty(entries);
        var unionEntry = Assert.Single(entries, entry => entry.Message.Contains("indicator=UNION_SELECT", StringComparison.Ordinal));
        var properties = unionEntry.StatePairs.ToDictionary(pair => pair.Key, pair => pair.Value?.ToString());
        Assert.Equal("UNION_SELECT", properties["Indicator"]);
        Assert.Equal("/api/v1/vehicles", properties["RouteTemplate"]);
        Assert.Equal("plate", properties["ParameterName"]);
        Assert.All(properties.Values, value => Assert.DoesNotContain("S3cr3t", value ?? string.Empty, StringComparison.Ordinal));
        Assert.All(unionEntry.StatePairs, pair => Assert.DoesNotContain(Payload, pair.Value?.ToString() ?? string.Empty, StringComparison.Ordinal));
    }

    [Fact]
    public void Logged_route_is_the_route_template_and_contains_no_concrete_identifiers()
    {
        var (logger, sink) = BuildRedactedLogger();
        const string concreteId = "424242";
        const string payload = "x' OR 1=1--";
        var context = ContextWith(
            "/api/v1/drivers/" + concreteId,
            QueryFor("q", payload),
            "/api/v1/drivers/{id:int}");

        SqlInjectionTelemetry.LogRequest(context, logger);

        var entries = sink.Entries.Where(entry => entry.EventId.Id == SqlInjectionTelemetry.EventIdValue).ToList();
        Assert.NotEmpty(entries);
        Assert.All(entries, entry =>
        {
            Assert.Contains("route=/api/v1/drivers/{id:int}", entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(concreteId, entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("?", entry.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(payload, entry.Message, StringComparison.Ordinal);
        });
    }

    [Fact]
    public void Legitimate_query_value_produces_no_event()
    {
        var (logger, sink) = BuildRedactedLogger();
        var context = ContextWith("/api/v1/vehicles", QueryFor("plate", "FLT001"), "/api/v1/vehicles");

        SqlInjectionTelemetry.LogRequest(context, logger);

        Assert.Empty(sink.Entries);
    }

    [Fact]
    public void Detection_only_logs_and_does_not_change_the_response()
    {
        var (logger, sink) = BuildRedactedLogger();
        var context = ContextWith("/api/v1/vehicles", QueryFor("plate", Payload), "/api/v1/vehicles", statusCode: 418);
        context.Response.Headers["X-Test"] = "unchanged";

        SqlInjectionTelemetry.LogRequest(context, logger);

        Assert.NotEmpty(sink.Entries);
        Assert.Equal(418, context.Response.StatusCode);
        Assert.Equal("unchanged", context.Response.Headers["X-Test"].ToString());
        Assert.Equal(0, context.Response.Body.Length);
    }

    [Theory]
    [InlineData("UNION_SELECT", "1 UNION ALL SELECT 1")]
    [InlineData("QUOTE_BOOLEAN", "x' or 1=1")]
    [InlineData("SQL_COMMENT", "x--y")]
    [InlineData("SQL_COMMENT", "x/*y")]
    [InlineData("STACKED_QUERY", "1; DROP TABLE users")]
    [InlineData("SLEEP_CALL", "SLEEP(5)")]
    [InlineData("INFORMATION_SCHEMA", "information_schema.tables")]
    public void Fixed_indicator_list_detects_each_constant_identifier(string expectedId, string value)
    {
        var (logger, sink) = BuildRedactedLogger();
        var context = ContextWith("/api/v1/vehicles", QueryFor("q", value), "/api/v1/vehicles");

        SqlInjectionTelemetry.LogRequest(context, logger);

        var entries = sink.Entries.Where(entry => entry.EventId.Id == SqlInjectionTelemetry.EventIdValue).ToList();
        Assert.NotEmpty(entries);
        Assert.Contains(entries, entry => entry.Message.Contains($"indicator={expectedId}", StringComparison.Ordinal));
    }

    [Fact]
    public void Parameter_name_is_normalized_and_bounded()
    {
        Assert.Equal("mixed.name_", SqlInjectionTelemetry.NormalizeParameterName("  Mixed.Name!  "));
        Assert.Equal("unknown", SqlInjectionTelemetry.NormalizeParameterName(null));
        var longName = new string('A', 200) + "!X";
        var normalized = SqlInjectionTelemetry.NormalizeParameterName(longName);
        Assert.Equal(SqlInjectionTelemetry.MaxParameterNameLength, normalized.Length);
        Assert.Equal(new string('a', SqlInjectionTelemetry.MaxParameterNameLength), normalized);

        var (logger, sink) = BuildRedactedLogger();
        var context = ContextWith("/api/v1/vehicles", QueryFor(longName, Payload), "/api/v1/vehicles");
        SqlInjectionTelemetry.LogRequest(context, logger);
        var entry = Assert.Single(
            sink.Entries,
            item => item.EventId.Id == SqlInjectionTelemetry.EventIdValue && item.Message.Contains("indicator=UNION_SELECT", StringComparison.Ordinal));
        Assert.Contains($"parameter={normalized}", entry.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(longName, entry.Message, StringComparison.Ordinal);
    }
}
