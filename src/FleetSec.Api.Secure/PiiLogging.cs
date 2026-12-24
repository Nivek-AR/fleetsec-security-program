using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace FleetSec.Api.Secure;

/// <summary>Redacts fictitious PII shapes from log text while keeping log markers readable.</summary>
public static class PiiRedactor
{
    private static readonly Regex JsonFieldPattern = new(
        @"(?<![A-Za-z0-9_])(?<field>""?(?:full_name|document|email|phone|plate)""?\s*[:=]\s*)(?:""[^""]*""|[^\s,;}\]]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex EmailPattern = new(
        @"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex PhonePattern = new(
        @"\+57\d{10}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    private static readonly Regex DocumentPattern = new(
        @"(?<!\d)1\d{9}(?!\d)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant);

    public static string Redact(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        var result = JsonFieldPattern.Replace(input, "${field}\"[REDACTED]\"");
        result = EmailPattern.Replace(result, "[REDACTED]");
        result = PhonePattern.Replace(result, "[REDACTED]");
        result = DocumentPattern.Replace(result, "[REDACTED]");
        return result;
    }
}

internal sealed class RedactedException : Exception
{
    private readonly string _redactedText;

    public RedactedException(Exception innerException, string redactedText)
        : base(redactedText, innerException)
    {
        _redactedText = redactedText;
    }

    public override string ToString() => _redactedText;
}

internal sealed class PiiRedactingLogger : ILogger
{
    private readonly ILogger _inner;

    public PiiRedactingLogger(ILogger inner)
    {
        _inner = inner;
    }

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull
    {
        // Scopes are redacted as well: structured scope state and plain-text scopes both pass
        // through PiiRedactor before reaching the inner logger.
        switch (state)
        {
            case string text:
                return _inner.BeginScope(PiiRedactor.Redact(text));
            case IEnumerable<KeyValuePair<string, object?>> pairs:
                var redacted = pairs
                    .Select(pair => new KeyValuePair<string, object?>(
                        pair.Key,
                        pair.Value is string textValue ? PiiRedactor.Redact(textValue) : pair.Value))
                    .ToList();
                return _inner.BeginScope(redacted);
            default:
                return _inner.BeginScope(state);
        }
    }

    public bool IsEnabled(LogLevel logLevel) => _inner.IsEnabled(logLevel);

    public void Log<TState>(
        LogLevel logLevel,
        EventId eventId,
        TState state,
        Exception? exception,
        Func<TState, Exception?, string> formatter)
    {
        if (!_inner.IsEnabled(logLevel))
        {
            return;
        }

        var message = PiiRedactor.Redact(formatter(state, exception));
        Exception? redactedException = exception is null
            ? null
            : new RedactedException(exception, PiiRedactor.Redact(exception.ToString()));

        _inner.Log(logLevel, eventId, message, redactedException, static (text, _) => text);
    }
}

/// <summary>Logger provider decorator that sanitizes messages and exceptions before forwarding them.</summary>
public sealed class PiiRedactingLoggerProvider : ILoggerProvider, ISupportExternalScope
{
    private readonly ILoggerProvider _inner;

    public PiiRedactingLoggerProvider(ILoggerProvider inner)
    {
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
    }

    public ILogger CreateLogger(string categoryName) => new PiiRedactingLogger(_inner.CreateLogger(categoryName));

    public void Dispose() => _inner.Dispose();

    public void SetScopeProvider(IExternalScopeProvider scopeProvider)
    {
        if (_inner is ISupportExternalScope scopeAware)
        {
            scopeAware.SetScopeProvider(scopeProvider);
        }
    }
}
