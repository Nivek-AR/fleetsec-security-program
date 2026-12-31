using System.Text.RegularExpressions;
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
        public List<Entry> Entries { get; } = new();

        public sealed record Entry(
            LogLevel Level,
            string Message,
            string? Exception,
            string? Scope,
            Exception? ExceptionObject);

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
                _provider.Entries.Add(new Entry(
                    logLevel,
                    formatter(state, exception),
                    exception?.ToString(),
                    _scopes.Count > 0 ? string.Join(" / ", _scopes) : null,
                    exception));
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
    public void Forwarded_exception_does_not_retain_original_exception()
    {
        var (logger, sink) = BuildLogger();
        var original = new InvalidOperationException("failure full_name=" + PiiName + " email=" + PiiEmail);

        logger.LogError(original, "boom");

        var entry = Assert.Single(sink.Entries);
        Assert.NotNull(entry.ExceptionObject);
        Assert.IsNotType<InvalidOperationException>(entry.ExceptionObject);
        Assert.Null(entry.ExceptionObject!.InnerException);
        Assert.DoesNotContain(PiiName, entry.ExceptionObject.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("Ana", entry.ExceptionObject.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("Torres", entry.ExceptionObject.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("ficticio", entry.ExceptionObject.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(PiiEmail, entry.ExceptionObject.ToString(), StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", entry.ExceptionObject.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Unquoted_sensitive_values_extend_to_next_pair_separator_or_end_of_text()
    {
        const string input =
            "full_name=Ana Torres (ficticio) email=ana.torres@example.test, document=unmatched-doc; " +
            "phone=+573000000001 note=kept";

        var redacted = PiiRedactor.Redact(input);

        Assert.DoesNotContain("Ana", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("Torres", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("ficticio", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain(PiiEmail, redacted, StringComparison.Ordinal);
        Assert.DoesNotContain(PiiPhone, redacted, StringComparison.Ordinal);
        Assert.Contains("full_name=\"[REDACTED]\"", redacted, StringComparison.Ordinal);
        Assert.Contains("email=\"[REDACTED]\"", redacted, StringComparison.Ordinal);
        Assert.Contains("document=\"[REDACTED]\"", redacted, StringComparison.Ordinal);
        Assert.Contains("phone=\"[REDACTED]\"", redacted, StringComparison.Ordinal);
        Assert.Contains("note=kept", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void Quoted_sensitive_values_and_redaction_idempotence()
    {
        var redacted = PiiRedactor.Redact("full_name=\"Ana Torres (ficticio)\" email=\"ana.torres@example.test\"");

        Assert.Equal("full_name=\"[REDACTED]\" email=\"[REDACTED]\"", redacted);
        Assert.Equal(redacted, PiiRedactor.Redact(redacted));
    }

    [Fact]
    public void Non_sensitive_url_and_spaces_are_not_cut_or_over_redacted()
    {
        const string input = "endpoint=https://example.test/path?q=hello world note=plain text";

        Assert.Equal(input, PiiRedactor.Redact(input));
    }

    [Fact]
    public void Sensitive_key_variants_follow_normalize_key_equivalence_and_block_longer_suffixes()
    {
        const string name = "Ana Torres (ficticio)";
        var input =
            $"FullName={name} full-name={name} FULL_NAME={name} E_Mail={name} " +
            $"f_u_l_l_n_a_m_e={name} f__u-l_l_n_a_m_e={name}";
        var redacted = PiiRedactor.Redact(input);

        Assert.Equal(6, redacted.Split("[REDACTED]").Length - 1);
        foreach (var fragment in new[] { "Ana", "Torres", "ficticio" })
        {
            Assert.DoesNotContain(fragment, redacted, StringComparison.Ordinal);
        }

        const string negative = "x-full_name=valor-seguro x_email=valor-seguro2 xfull_name=valor-seguro3";
        Assert.Equal(negative, PiiRedactor.Redact(negative));
        Assert.Equal(
            "x-full_name=valor-seguro full-name=\"[REDACTED]\"",
            PiiRedactor.Redact($"x-full_name=valor-seguro full-name={name}"));
    }

    [Fact]
    public void Null_and_empty_inputs_do_not_throw()
    {
        Assert.Equal(string.Empty, PiiRedactor.Redact(string.Empty));
        Assert.Equal("plain text", PiiRedactor.Redact("plain text"));
    }

    private const string TimeoutFallbackMarker = "[REDACTION_FAILED]";
    private static readonly TimeSpan DeterministicTimeout = TimeSpan.FromTicks(1);

    private static string TimeoutInput(string trigger) =>
        $"full_name={PiiName} email={PiiEmail} phone={PiiPhone} document={PiiDocument}\n{trigger}";

    private static void AssertFailClosedWithoutOriginalContent(string input, string redacted)
    {
        Assert.Equal(TimeoutFallbackMarker, redacted);
        Assert.NotEqual(input, redacted);
        foreach (var value in PiiValues)
        {
            Assert.DoesNotContain(value, redacted, StringComparison.Ordinal);
        }

        Assert.DoesNotContain("Ana", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("Torres", redacted, StringComparison.Ordinal);
        Assert.DoesNotContain("ficticio", redacted, StringComparison.Ordinal);
    }

    [Fact]
    public void All_redactor_patterns_have_finite_250ms_timeout()
    {
        var expected = TimeSpan.FromMilliseconds(250);
        Assert.Equal(expected, PiiRedactor.RegexTimeout);
        Assert.Equal(expected, PiiRedactor.JsonFieldPattern.MatchTimeout);
        Assert.Equal(expected, PiiRedactor.EmailPattern.MatchTimeout);
        Assert.Equal(expected, PiiRedactor.PhonePattern.MatchTimeout);
        Assert.Equal(expected, PiiRedactor.DocumentPattern.MatchTimeout);
    }

    [Fact]
    public void JsonField_pattern_timeout_fails_closed_without_returning_original_content()
    {
        var input = TimeoutInput("full_name=" + new string('a', 100_000));

        var redacted = PiiRedactor.Redact(
            input,
            PiiRedactor.CreateJsonFieldPattern(DeterministicTimeout),
            PiiRedactor.EmailPattern,
            PiiRedactor.PhonePattern,
            PiiRedactor.DocumentPattern);

        AssertFailClosedWithoutOriginalContent(input, redacted);
    }

    [Fact]
    public void Email_pattern_timeout_fails_closed_without_returning_original_content()
    {
        var input = TimeoutInput(new string('a', 50_000) + "@" + new string('b', 50_000));

        var redacted = PiiRedactor.Redact(
            input,
            PiiRedactor.JsonFieldPattern,
            PiiRedactor.CreateEmailPattern(DeterministicTimeout),
            PiiRedactor.PhonePattern,
            PiiRedactor.DocumentPattern);

        AssertFailClosedWithoutOriginalContent(input, redacted);
    }

    [Fact]
    public void Phone_pattern_timeout_fails_closed_without_returning_original_content()
    {
        var input = TimeoutInput(string.Concat(Enumerable.Repeat("+57x", 50_000)));

        var redacted = PiiRedactor.Redact(
            input,
            PiiRedactor.JsonFieldPattern,
            PiiRedactor.EmailPattern,
            PiiRedactor.CreatePhonePattern(DeterministicTimeout),
            PiiRedactor.DocumentPattern);

        AssertFailClosedWithoutOriginalContent(input, redacted);
    }

    [Fact]
    public void Document_pattern_timeout_fails_closed_without_returning_original_content()
    {
        var input = TimeoutInput(string.Concat(Enumerable.Repeat("a1", 50_000)));

        var redacted = PiiRedactor.Redact(
            input,
            PiiRedactor.JsonFieldPattern,
            PiiRedactor.EmailPattern,
            PiiRedactor.PhonePattern,
            PiiRedactor.CreateDocumentPattern(DeterministicTimeout));

        AssertFailClosedWithoutOriginalContent(input, redacted);
    }
}
