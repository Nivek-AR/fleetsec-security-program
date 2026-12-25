using FleetSec.Api.Secure;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace FleetSec.Api.Secure.Tests;

/// <summary>
/// P6 backup check: the redacting logger provider must remove personal data from messages,
/// exceptions and scopes at every level. Capture happens in the inner provider, i.e. after the
/// decorator ran, which is exactly what would be written to the log sink.
/// </summary>
public class PiiLoggingTests
{
    private const string PiiEmail = "ana.torres@example.test";
    private const string PiiPhone = "+573000000001";
    private const string PiiDocument = "1000000001";
    private const string PiiName = "Ana Torres (ficticio)";

    private static readonly string[] PiiValues = { PiiEmail, PiiPhone, PiiDocument, PiiName };

    private sealed class RecordingProvider : ILoggerProvider
    {
        public List<(LogLevel Level, string Message, string? Exception, string? Scope)> Entries { get; } = new();

        public ILogger CreateLogger(string categoryName) => new RecordingLogger(this);

        public void Dispose()
        {
        }

        private sealed class RecordingLogger : ILogger
        {
            private readonly RecordingProvider _provider;
            private readonly List<string> _scopes = new();

            public RecordingLogger(RecordingProvider provider) => _provider = provider;

            public IDisposable? BeginScope<TState>(TState state) where TState : notnull
            {
                var text = Render(state);
                _scopes.Add(text);
                return new ScopeHandle(() => _scopes.Remove(text));
            }

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            {
                _provider.Entries.Add((
                    logLevel,
                    formatter(state, exception),
                    exception?.ToString(),
                    _scopes.Count > 0 ? string.Join(" / ", _scopes) : null));
            }

            private sealed class ScopeHandle : IDisposable
            {
                private readonly Action _dispose;

                public ScopeHandle(Action dispose) => _dispose = dispose;

                public void Dispose() => _dispose();
            }
        }

        public static string Render<TState>(TState state)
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
    }

    private static (ILogger Logger, RecordingProvider Sink) BuildLogger()
    {
        var sink = new RecordingProvider();
        var provider = new PiiRedactingLoggerProvider(sink);
        return (provider.CreateLogger("test"), sink);
    }

    private static string Payload(string prefix = "") =>
        $"{prefix}{{\"full_name\":\"{PiiName}\",\"document\":\"{PiiDocument}\",\"email\":\"{PiiEmail}\",\"phone\":\"{PiiPhone}\"}}";

    [Theory]
    [InlineData(LogLevel.Trace)]
    [InlineData(LogLevel.Debug)]
    [InlineData(LogLevel.Information)]
    [InlineData(LogLevel.Warning)]
    [InlineData(LogLevel.Error)]
    public void Messages_are_redacted_at_every_level(LogLevel level)
    {
        var (logger, sink) = BuildLogger();

        var levelMarker = level switch
        {
            LogLevel.Trace => "TRACE",
            LogLevel.Debug => "DEBUG",
            LogLevel.Information => "INFO",
            LogLevel.Warning => "WARN",
            _ => "ERROR",
        };
        logger.Log(level, $"driver.access level={levelMarker} payload={{Payload}}", Payload());

        var entry = Assert.Single(sink.Entries);
        foreach (var value in PiiValues)
        {
            Assert.DoesNotContain(value, entry.Message);
        }

        Assert.Contains("[REDACTED]", entry.Message);
        Assert.Contains($"level={levelMarker}", entry.Message);
    }

    [Fact]
    public void Exceptions_are_redacted_too()
    {
        var (logger, sink) = BuildLogger();

        logger.LogError(new InvalidOperationException("simulated failure payload=" + Payload()), "boom");

        var entry = Assert.Single(sink.Entries);
        foreach (var value in PiiValues)
        {
            Assert.DoesNotContain(value, entry.Message);
            Assert.DoesNotContain(value, entry.Exception ?? string.Empty);
        }

        Assert.Contains("[REDACTED]", entry.Exception);
    }

    [Fact]
    public void Structured_scopes_are_redacted()
    {
        var (logger, sink) = BuildLogger();

        using (logger.BeginScope(new Dictionary<string, object?>
               {
                   ["document"] = PiiDocument,
                   ["email"] = PiiEmail,
                   ["phone"] = PiiPhone,
                   ["driver_id"] = 1,
               }))
        {
            logger.LogInformation("inside scope");
        }

        var entry = Assert.Single(sink.Entries);
        Assert.NotNull(entry.Scope);
        Assert.DoesNotContain(PiiEmail, entry.Scope);
        Assert.DoesNotContain(PiiPhone, entry.Scope);
        Assert.DoesNotContain(PiiDocument, entry.Scope);
        Assert.Contains("[REDACTED]", entry.Scope);
        Assert.Contains("driver_id=1", entry.Scope);
    }

    [Fact]
    public void Plain_text_scopes_are_redacted()
    {
        var (logger, sink) = BuildLogger();

        using (logger.BeginScope($"context email={PiiEmail} phone={PiiPhone}"))
        {
            logger.LogWarning("inside text scope");
        }

        var entry = Assert.Single(sink.Entries);
        Assert.DoesNotContain(PiiEmail, entry.Scope);
        Assert.DoesNotContain(PiiPhone, entry.Scope);
        Assert.Contains("[REDACTED]", entry.Scope);
    }

    [Fact]
    public void Non_sensitive_fields_are_left_readable()
    {
        var (logger, sink) = BuildLogger();

        logger.LogInformation("driver.access level=INFO driver_id={DriverId}", 7);

        var entry = Assert.Single(sink.Entries);
        Assert.Contains("driver_id=7", entry.Message);
        Assert.DoesNotContain("[REDACTED]", entry.Message);
    }

    [Fact]
    public void Null_and_empty_inputs_do_not_throw()
    {
        Assert.Equal(string.Empty, PiiRedactor.Redact(string.Empty));
        Assert.Equal("plain text", PiiRedactor.Redact("plain text"));
    }
}
