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
    internal static readonly TimeSpan RegexTimeout = TimeSpan.FromMilliseconds(250);

    private const string SensitiveFieldPattern =
        "f[_-]*u[_-]*l[_-]*l[_-]*n[_-]*a[_-]*m[_-]*e"
        + "|d[_-]*o[_-]*c[_-]*u[_-]*m[_-]*e[_-]*n[_-]*t"
        + "|e[_-]*m[_-]*a[_-]*i[_-]*l"
        + "|p[_-]*h[_-]*o[_-]*n[_-]*e"
        + "|p[_-]*l[_-]*a[_-]*t[_-]*e";

    internal static readonly Regex JsonFieldPattern = CreateJsonFieldPattern(RegexTimeout);
    internal static readonly Regex EmailPattern = CreateEmailPattern(RegexTimeout);
    internal static readonly Regex PhonePattern = CreatePhonePattern(RegexTimeout);
    internal static readonly Regex DocumentPattern = CreateDocumentPattern(RegexTimeout);

    internal static Regex CreateJsonFieldPattern(TimeSpan timeout) => new(
        @"(?<![A-Za-z0-9_-])(?<field>""?(?:" + SensitiveFieldPattern + @")""?\s*[:=]\s*)(?:""[^""]*""|\[REDACTED\]|\[REDACTION_FAILED\]|[^\r\n,;}\]]*?)(?=$|[\r\n,;}\]]|\s+[A-Za-z_][A-Za-z0-9_-]*\s*[:=])",
        RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant,
        timeout);

    internal static Regex CreateEmailPattern(TimeSpan timeout) => new(
        @"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        timeout);

    internal static Regex CreatePhonePattern(TimeSpan timeout) => new(
        @"\+57\d{10}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        timeout);

    internal static Regex CreateDocumentPattern(TimeSpan timeout) => new(
        @"(?<!\d)1\d{9}(?!\d)",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        timeout);

    public static string Redact(string input)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        return Redact(input, JsonFieldPattern, EmailPattern, PhonePattern, DocumentPattern);
    }

    internal static string Redact(
        string input,
        Regex jsonFieldPattern,
        Regex emailPattern,
        Regex phonePattern,
        Regex documentPattern)
    {
        if (string.IsNullOrEmpty(input))
        {
            return input;
        }

        try
        {
            var result = jsonFieldPattern.Replace(input, "${field}\"[REDACTED]\"");
            result = emailPattern.Replace(result, "[REDACTED]");
            result = phonePattern.Replace(result, "[REDACTED]");
            result = documentPattern.Replace(result, "[REDACTED]");
            return result;
        }
        catch (RegexMatchTimeoutException)
        {
            return PiiSanitizer.SafeFallbackValue;
        }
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

            if (value is IEnumerable enumerable)
            {
                return SanitizeEnumerable(enumerable);
            }

            if (IsPreservedScalar(value))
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

    public static string SanitizeEnumerable(IEnumerable enumerable)
    {
        var builder = new StringBuilder();
        var first = true;
        foreach (var item in enumerable)
        {
            if (!first)
            {
                builder.Append(", ");
            }

            first = false;
            builder.Append(SanitizeEnumerableElement(item, 0));
        }

        return builder.ToString();
    }

    private static string SanitizeEnumerableElement(object? element, int depth)
    {
        if (depth > 8)
        {
            return SafeFallbackValue;
        }

        if (element is null)
        {
            return "(null)";
        }

        if (element is string text)
        {
            return PiiRedactor.Redact(text);
        }

        if (element is IEnumerable nested)
        {
            var builder = new StringBuilder();
            var first = true;
            foreach (var item in nested)
            {
                if (!first)
                {
                    builder.Append(", ");
                }

                first = false;
                builder.Append(SanitizeEnumerableElement(item, depth + 1));
            }

            return builder.ToString();
        }

        return PiiRedactor.Redact(ConvertToString(element));
    }

    public static string RenderValue(object? value)
    {
        try
        {
            return value switch
            {
                null => "(null)",
                string text => text,
                IEnumerable enumerable => SanitizeEnumerable(enumerable),
                _ => ConvertToString(value),
            };
        }
        catch
        {
            return SafeFallbackValue;
        }
    }

    private static bool IsPreservedScalar(object value) =>
        IsNumeric(value)
        || value is DateTime or DateTimeOffset or TimeSpan or Guid;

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

    public RedactedException(string redactedText)
        : base(redactedText)
    {
        _redactedText = redactedText;
    }

    public override string ToString() => _redactedText;
}

internal sealed class PiiRedactingLogger : ILogger
{
    private const string NullValue = "(null)";

    private readonly ILogger _inner;

    public PiiRedactingLogger(ILogger inner)
    {
        _inner = inner;
    }

    public IDisposable? BeginScope<TState>(TState state) where TState : notnull =>
        _inner.BeginScope(SanitizeScope(state));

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

        List<KeyValuePair<string, object?>> sanitizedPairs;
        string message;
        if (state is IEnumerable<KeyValuePair<string, object?>> structured)
        {
            if (!TrySanitizeStructured(structured, out sanitizedPairs, out var hasOriginalFormat, out var originalFormat))
            {
                message = PiiSanitizer.SafeFallbackValue;
            }
            else if (hasOriginalFormat)
            {
                message = BuildMessageFromOriginalFormat(originalFormat, sanitizedPairs);
            }
            else
            {
                message = BuildPairMessage(sanitizedPairs);
            }
        }
        else
        {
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

            sanitizedPairs = new List<KeyValuePair<string, object?>>
            {
                new("{OriginalFormat}", text),
            };
            message = text;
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

    internal static object SanitizeScope(object? state)
    {
        try
        {
            if (state is null)
            {
                return string.Empty;
            }

            if (state is string text)
            {
                return PiiRedactor.Redact(text);
            }

            if (state is IEnumerable<KeyValuePair<string, object?>> structured)
            {
                if (!TrySanitizeStructured(structured, out var sanitizedPairs, out _, out _))
                {
                    return PiiSanitizer.SafeFallbackValue;
                }

                var scopeMessage = BuildPairMessage(sanitizedPairs);
                return new SanitizedLogState(sanitizedPairs, scopeMessage);
            }

            return PiiRedactor.Redact(PiiSanitizer.ConvertToString(state));
        }
        catch
        {
            return PiiSanitizer.SafeFallbackValue;
        }
    }

    private static bool TrySanitizeStructured(
        IEnumerable<KeyValuePair<string, object?>> structured,
        out List<KeyValuePair<string, object?>> sanitizedPairs,
        out bool hasOriginalFormat,
        out string? originalFormat)
    {
        var pairs = new List<KeyValuePair<string, object?>>();
        var foundOriginalFormat = false;
        string? template = null;
        try
        {
            foreach (var pair in structured)
            {
                var key = pair.Key ?? string.Empty;
                if (string.Equals(key, "{OriginalFormat}", StringComparison.Ordinal))
                {
                    foundOriginalFormat = true;
                    template = pair.Value as string;
                }

                pairs.Add(new KeyValuePair<string, object?>(key, PiiSanitizer.SanitizeValue(key, pair.Value)));
            }
        }
        catch
        {
            sanitizedPairs = new List<KeyValuePair<string, object?>>
            {
                new("{OriginalFormat}", PiiSanitizer.SafeFallbackValue),
            };
            hasOriginalFormat = false;
            originalFormat = null;
            return false;
        }

        sanitizedPairs = pairs;
        hasOriginalFormat = foundOriginalFormat;
        originalFormat = template;
        return true;
    }

    private static string BuildPairMessage(IReadOnlyList<KeyValuePair<string, object?>> pairs)
    {
        try
        {
            return string.Join(
                ";",
                pairs.Select(pair => $"{pair.Key}={PiiSanitizer.RenderValue(pair.Value)}"));
        }
        catch
        {
            return PiiSanitizer.SafeFallbackValue;
        }
    }

    private static string BuildMessageFromOriginalFormat(
        string? originalFormat,
        IReadOnlyList<KeyValuePair<string, object?>> sanitizedPairs)
    {
        if (originalFormat is null)
        {
            return PiiSanitizer.SafeFallbackValue;
        }

        try
        {
            var arguments = new List<object?>();
            foreach (var pair in sanitizedPairs)
            {
                if (string.Equals(pair.Key, "{OriginalFormat}", StringComparison.Ordinal))
                {
                    continue;
                }

                arguments.Add(ToFormatArgument(pair.Value));
            }

            var compositeFormat = BuildCompositeFormat(originalFormat, out var placeholderCount);
            if (placeholderCount > arguments.Count)
            {
                return PiiSanitizer.SafeFallbackValue;
            }

            var formatArguments = new object?[placeholderCount];
            for (var i = 0; i < placeholderCount; i++)
            {
                formatArguments[i] = arguments[i];
            }

            var rendered = string.Format(CultureInfo.InvariantCulture, compositeFormat, formatArguments);
            return PiiRedactor.Redact(rendered);
        }
        catch
        {
            return PiiSanitizer.SafeFallbackValue;
        }
    }

    private static object? ToFormatArgument(object? sanitizedValue)
    {
        return sanitizedValue switch
        {
            null => NullValue,
            string text => text,
            IEnumerable enumerable => PiiSanitizer.SanitizeEnumerable(enumerable),
            _ => sanitizedValue,
        };
    }

    private static string BuildCompositeFormat(string template, out int placeholderCount)
    {
        var builder = new StringBuilder(template.Length + 8);
        var index = 0;
        var scanIndex = 0;
        while (scanIndex < template.Length)
        {
            var current = template[scanIndex];
            if (current == '{')
            {
                if (scanIndex + 1 < template.Length && template[scanIndex + 1] == '{')
                {
                    builder.Append("{{");
                    scanIndex += 2;
                    continue;
                }

                var closeBraceIndex = template.IndexOf('}', scanIndex + 1);
                if (closeBraceIndex < 0)
                {
                    throw new FormatException("Unclosed placeholder in log template.");
                }

                var formatDelimiterIndex = closeBraceIndex;
                for (var i = scanIndex + 1; i < closeBraceIndex; i++)
                {
                    if (template[i] is ',' or ':')
                    {
                        formatDelimiterIndex = i;
                        break;
                    }
                }

                builder.Append('{');
                builder.Append(index.ToString(CultureInfo.InvariantCulture));
                if (formatDelimiterIndex < closeBraceIndex)
                {
                    builder.Append(template, formatDelimiterIndex, closeBraceIndex - formatDelimiterIndex);
                }

                builder.Append('}');
                index++;
                scanIndex = closeBraceIndex + 1;
                continue;
            }

            if (current == '}')
            {
                if (scanIndex + 1 < template.Length && template[scanIndex + 1] == '}')
                {
                    builder.Append("}}");
                    scanIndex += 2;
                    continue;
                }

                throw new FormatException("Unmatched closing brace in log template.");
            }

            builder.Append(current);
            scanIndex++;
        }

        placeholderCount = index;
        return builder.ToString();
    }

    private static Exception? RedactException(Exception? exception)
    {
        if (exception is null)
        {
            return null;
        }

        try
        {
            return new RedactedException(PiiRedactor.Redact(exception.ToString()));
        }
        catch
        {
            return new RedactedException(PiiSanitizer.SafeFallbackValue);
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
            scopeAware.SetScopeProvider(new SanitizingScopeProvider(scopeProvider));
        }
    }

    private sealed class SanitizingScopeProvider : IExternalScopeProvider
    {
        private readonly IExternalScopeProvider _inner;

        public SanitizingScopeProvider(IExternalScopeProvider inner)
        {
            _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        }

        public void ForEachScope<TState>(Action<object?, TState> callback, TState state)
        {
            _inner.ForEachScope(
                static (scope, callbackState) =>
                    callbackState.Callback(PiiRedactingLogger.SanitizeScope(scope), callbackState.State),
                (Callback: callback, State: state));
        }

        public IDisposable Push(object? state) => _inner.Push(state);
    }
}
