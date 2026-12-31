using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Logging;

namespace FleetSec.Api.Secure;

/// <summary>
/// Structured security telemetry for SQL Injection indicators in query-string values on /api/v1
/// routes. It only logs: it never blocks the request nor changes the response. The event carries
/// a constant indicator id from the fixed list below, the real endpoint route template (taken from
/// the matched <see cref="RouteEndpoint"/>, never rebuilt from the request path) and the normalized
/// parameter name bounded to <see cref="MaxParameterNameLength"/> characters. It never logs the
/// matched fragment or the parameter value.
/// </summary>
internal static class SqlInjectionTelemetry
{
    public const int MaxParameterNameLength = 64;
    public const int EventIdValue = 9001;
    public const string EventName = "sql_injection_indicator";

    /// <summary>Fixed documented indicator list: constant id and matching pattern.</summary>
    internal static readonly IReadOnlyList<(string Id, Regex Pattern)> Indicators = new List<(string Id, Regex Pattern)>
    {
        ("UNION_SELECT", new Regex(@"\bunion\s+(?:all\s+)?select\b", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("QUOTE_BOOLEAN", new Regex(@"['""]\s*(?:or|and)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("SQL_COMMENT", new Regex(@"--|/\*", RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("STACKED_QUERY", new Regex(@";\s*(?:select|insert|update|delete|drop|alter|create|exec|execute|truncate|grant|revoke)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("SLEEP_CALL", new Regex(@"\bsleep\s*\(", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant)),
        ("INFORMATION_SCHEMA", new Regex(@"\binformation_schema\b", RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant)),
    };

    internal sealed record Detection(string Indicator, string RouteTemplate, string ParameterName);

    internal static IReadOnlyList<Detection> Analyze(
        IEnumerable<KeyValuePair<string, string?>> queryParameters,
        string routeTemplate)
    {
        var detections = new List<Detection>();
        foreach (var parameter in queryParameters)
        {
            var value = parameter.Value;
            if (string.IsNullOrEmpty(value))
            {
                continue;
            }

            var parameterName = NormalizeParameterName(parameter.Key);
            foreach (var (id, pattern) in Indicators)
            {
                if (pattern.IsMatch(value))
                {
                    detections.Add(new Detection(id, routeTemplate, parameterName));
                }
            }
        }

        return detections;
    }

    internal static string NormalizeParameterName(string? name)
    {
        var source = string.IsNullOrWhiteSpace(name) ? "unknown" : name.Trim().ToLowerInvariant();
        var builder = new StringBuilder(Math.Min(source.Length, MaxParameterNameLength));
        foreach (var character in source)
        {
            if (builder.Length >= MaxParameterNameLength)
            {
                break;
            }

            var allowed = (character >= 'a' && character <= 'z') ||
                          (character >= '0' && character <= '9') ||
                          character is '_' or '.' or '-';
            builder.Append(allowed ? character : '_');
        }

        return builder.Length == 0 ? "unknown" : builder.ToString();
    }

    /// <summary>
    /// Inspects a matched /api/v1 request and logs one event per detected indicator. The route
    /// template comes from the selected endpoint; requests without a matched route template are
    /// not logged. Response status, headers and body are not touched.
    /// </summary>
    internal static void LogRequest(HttpContext context, ILogger logger)
    {
        if (!context.Request.Path.StartsWithSegments("/api/v1"))
        {
            return;
        }

        if (context.Request.Query.Count == 0)
        {
            return;
        }

        if (context.GetEndpoint() is not RouteEndpoint endpoint)
        {
            return;
        }

        var routeTemplate = endpoint.RoutePattern.RawText;
        if (string.IsNullOrEmpty(routeTemplate) || !routeTemplate.StartsWith("/api/v1", StringComparison.Ordinal))
        {
            return;
        }

        var parameters = context.Request.Query
            .Select(pair => new KeyValuePair<string, string?>(pair.Key, pair.Value.ToString()));

        foreach (var detection in Analyze(parameters, routeTemplate))
        {
            logger.LogWarning(
                new EventId(EventIdValue, EventName),
                "security.sql_injection indicator={Indicator} route={RouteTemplate} parameter={ParameterName}",
                detection.Indicator,
                detection.RouteTemplate,
                detection.ParameterName);
        }
    }
}
