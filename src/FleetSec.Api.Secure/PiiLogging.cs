using System.Collections;
using System.Globalization;
using System.Text;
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

internal static class PiiSanitizer
{
    public const string RedactedValue = "[REDACTED]";
    public const string SafeFallbackValue = "[REDACTION_FAILED]";

    private static readonly HashSet<string> SensitiveKeys = new(StringComparer.Ordinal)
    {
        "fullname",
        "document",
        "email",
        "phone",
        "plate",
    };

    public static string NormalizeKey(string key)
    {
        if (string.IsNullOrEmpty(key))
        {
            return string.Empty;
        }

        var builder = new StringBuilder(key.Length);
        foreach (var character in key)
        {
            if (character is '_' or '-')
            {
                continue;
            }

            builder.Append(char.ToLowerInvariant(character));
        }

        return builder.ToString();
    }

    public static bool IsSensitiveKey(string key) => SensitiveKeys.Contains(NormalizeKey(key));

    public static object? SanitizeValue(string key, object? value)
    {
        try
        {
            if (IsSensitiveKey(key))
            {
                return RedactedValue;
            }

            if (string.Equals(key, "{OriginalFormat}", StringComparison.Ordinal))
            {
                return value is null
                    ? null
                    : PiiRedactor.Redact(ConvertToString(value));
            }

            if (value is null)
            {
                return null;
            }

            if (value is bool)
            {
                return value;
            }

            if (value is string text)
            {
                return PiiRedactor.Redact(text);
            }

            if (IsNumeric(value))
            {
                var representation = ConvertToString(value);
                var redacted = PiiRedactor.Redact(representation);
                return string.Equals(representation, redacted, StringComparison.Ordinal) ? value : redacted;
            }

            return PiiRedactor.Redact(ConvertToString(value));
        }
        catch
        {
            return SafeFallbackValue;
        }
    }

    public static string ConvertToString(object value)
    {
        if (value is IFormattable formattable)
        {
            return formattable.ToString(null, CultureInfo.InvariantCulture) ?? string.Empty;
        }

        return Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty;
    }

    public static string RenderValue(object? value)
    {
        try
        {
            return value switch
            {
                null => string.Empty,
                string text => text,
                _ => ConvertToString(value),
            };
        }
        catch
        {
            return SafeFallbackValue;
        }
    }

    private static bool IsNumeric(object value) =>
        value is sbyte or byte or short or ushort or int or uint or long or ulong
            or float or double or decimal or Half or Int128 or UInt128
        || string.Equals(value.GetType().FullName, "System.Numerics.BigInteger", StringComparison.Ordinal);
}

internal sealed class SanitizedLogState : IReadOnlyList<KeyValuePair<string, object?>>
{
    private readonly KeyValuePair<string, object?>[] _pairs;
    private readonly string _message;

    public SanitizedLogState(IReadOnlyList<KeyValuePair<string, object?>> pairs, string message)
    {
        _pairs = pairs.ToArray();
        _message = message;
    }

    public KeyValuePair<string, object?> this[int index] => _pairs[index];

    public int Count => _pairs.Length;

    public IEnumerator<KeyValuePair<string, object?>> GetEnumerator() =>
        ((IEnumerable<KeyValuePair<string, object?>>)_pairs).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => _pairs.GetEnumerator();

    public override string ToString() => _message;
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
        if (state is string text)
        {
            return _inner.BeginScope(PiiRedactor.Redact(text));
        }

        if (state is IEnumerable<KeyValuePair<string, object?>>)
        {
            var sanitizedPairs = SanitizePairs(state);
            var scopeMessage = string.Join(
                ";",
                sanitizedPairs.Select(pair => $"{pair.Key}={PiiSanitizer.RenderValue(pair.Value)}"));
            return _inner.BeginScope(new SanitizedLogState(sanitizedPairs, scopeMessage));
        }

        string converted;
        try
        {
            converted = PiiRedactor.Redact(PiiSanitizer.ConvertToString(state!));
        }
        catch
        {
            converted = PiiSanitizer.SafeFallbackValue;
        }

        return _inner.BeginScope(converted);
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

        var sanitizedPairs = SanitizePairs(state);
        string message;
        try
        {
            message = PiiRedactor.Redact(formatter(state, exception));
        }
        catch
        {
            message = BuildFallbackMessage(sanitizedPairs);
        }

        var redactedException = RedactException(exception);
        var sanitizedState = new SanitizedLogState(sanitizedPairs, message);
        _inner.Log(
            logLevel,
            eventId,
            sanitizedState,
            redactedException,
            static (sanitized, _) => sanitized.ToString());
    }

    private static List<KeyValuePair<string, object?>> SanitizePairs<TState>(TState state)
    {
        var pairs = new List<KeyValuePair<string, object?>>();
        if (state is IEnumerable<KeyValuePair<string, object?>> structured)
        {
            try
            {
                foreach (var pair in structured)
                {
                    var key = pair.Key ?? string.Empty;
                    pairs.Add(new KeyValuePair<string, object?>(key, PiiSanitizer.SanitizeValue(key, pair.Value)));
                }
            }
            catch
            {
                pairs.Clear();
                pairs.Add(new KeyValuePair<string, object?>("{OriginalFormat}", PiiSanitizer.SafeFallbackValue));
            }

            return pairs;
        }

        string text;
        try
        {
            text = PiiRedactor.Redact(
                state is string stringState
                    ? stringState
                    : PiiSanitizer.ConvertToString(state!));
        }
        catch
        {
            text = PiiSanitizer.SafeFallbackValue;
        }

        pairs.Add(new KeyValuePair<string, object?>("{OriginalFormat}", text));
        return pairs;
    }

    private static string BuildFallbackMessage(IReadOnlyList<KeyValuePair<string, object?>> pairs)
    {
        try
        {
            string? template = null;
            foreach (var pair in pairs)
            {
                if (string.Equals(pair.Key, "{OriginalFormat}", StringComparison.Ordinal))
                {
                    template = pair.Value as string;
                    break;
                }
            }

            if (string.IsNullOrEmpty(template))
            {
                return PiiSanitizer.SafeFallbackValue;
            }

            var message = template;
            foreach (var pair in pairs)
            {
                if (string.Equals(pair.Key, "{OriginalFormat}", StringComparison.Ordinal))
                {
                    continue;
                }

                var pattern = "\\{" + Regex.Escape(pair.Key) + "(?::[^}]*)?\\}";
                message = Regex.Replace(
                    message,
                    pattern,
                    _ => PiiSanitizer.RenderValue(pair.Value),
                    RegexOptions.CultureInvariant);
            }

            return PiiRedactor.Redact(message);
        }
        catch
        {
            return PiiSanitizer.SafeFallbackValue;
        }
    }

    private static Exception? RedactException(Exception? exception)
    {
        if (exception is null)
        {
            return null;
        }

        try
        {
            return new RedactedException(exception, PiiRedactor.Redact(exception.ToString()));
        }
        catch
        {
            return new RedactedException(exception, PiiSanitizer.SafeFallbackValue);
        }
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
