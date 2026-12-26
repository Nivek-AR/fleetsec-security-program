using System.Net;
using System.Net.Sockets;
using Amazon.Runtime;

namespace FleetSec.Api.Secure.RateLimiting;

public enum RateLimitFailureKind
{
    Transient,
    Permanent,
}

public enum RateLimitFailureReason
{
    Unavailable,
    Timeout,
    Throttled,
    AccessDenied,
    Configuration,
    Unexpected,
}

public readonly record struct RateLimitStoreFailure(RateLimitFailureKind Kind, RateLimitFailureReason Reason);

/// <summary>
/// Separates a transient DynamoDB outage (network error, timeout, throttling after retries,
/// service unavailable) from a permanent configuration or permission error. Only transient
/// failures may open the controlled local degradation; permanent errors remain visible.
/// </summary>
public static class RateLimitFailureClassifier
{
    private static readonly HashSet<string> ThrottleCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "ProvisionedThroughputExceededException",
        "ThrottlingException",
        "Throttling",
        "RequestLimitExceeded",
        "LimitExceededException",
        "TooManyRequestsException",
        "SlowDown",
    };

    private static readonly HashSet<string> TransientServiceCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "ServiceUnavailable",
        "ServiceUnavailableException",
        "InternalServerError",
        "InternalFailure",
        "RequestTimeout",
        "RequestTimeoutException",
        "PriorRequestNotComplete",
    };

    private static readonly string[] AccessDeniedMarkers =
    {
        "AccessDenied",
        "Unauthorized",
        "InvalidClientTokenId",
        "UnrecognizedClient",
        "SignatureDoesNotMatch",
        "ExpiredToken",
        "AuthFailure",
        "InvalidAccessKeyId",
        "MissingAuthenticationToken",
        "IncompleteSignature",
        "InvalidSignatureException",
        "Forbidden",
    };

    public static RateLimitStoreFailure Classify(Exception exception)
    {
        ArgumentNullException.ThrowIfNull(exception);
        var root = Unwrap(exception);

        if (root is AmazonServiceException service)
        {
            var code = service.ErrorCode ?? string.Empty;
            var status = (int)service.StatusCode;
            if (IsThrottle(code, status))
            {
                return new RateLimitStoreFailure(RateLimitFailureKind.Transient, RateLimitFailureReason.Throttled);
            }

            if (IsTransientServiceCode(code) || status is 429 or >= 500)
            {
                return new RateLimitStoreFailure(RateLimitFailureKind.Transient, RateLimitFailureReason.Unavailable);
            }

            var networkCause = FindNetworkCause(service);
            if (networkCause is not null)
            {
                return ClassifyNetwork(networkCause);
            }

            if (status is 401 or 403 || ContainsAny(code, AccessDeniedMarkers))
            {
                return new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.AccessDenied);
            }

            return new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.Configuration);
        }

        if (root is AmazonClientException clientException)
        {
            var networkCause = FindNetworkCause(clientException);
            return networkCause is null
                ? new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.Configuration)
                : ClassifyNetwork(networkCause);
        }

        var cause = FindNetworkCause(root);
        if (cause is not null)
        {
            return ClassifyNetwork(cause);
        }

        return root is ArgumentException or InvalidOperationException
            ? new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.Configuration)
            : new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.Unexpected);
    }

    private static Exception Unwrap(Exception exception)
    {
        while (exception is AggregateException { InnerExceptions.Count: > 0 } aggregate)
        {
            exception = aggregate.InnerExceptions[0];
        }

        return exception;
    }

    private static Exception? FindNetworkCause(Exception exception)
    {
        for (var current = exception; current is not null; current = current.InnerException)
        {
            if (current is TimeoutException or OperationCanceledException or TaskCanceledException
                or HttpRequestException or IOException or SocketException or WebException)
            {
                return current;
            }
        }

        return null;
    }

    private static RateLimitStoreFailure ClassifyNetwork(Exception exception) =>
        exception is TimeoutException or OperationCanceledException or TaskCanceledException or WebException { Status: WebExceptionStatus.Timeout }
            ? new RateLimitStoreFailure(RateLimitFailureKind.Transient, RateLimitFailureReason.Timeout)
            : new RateLimitStoreFailure(RateLimitFailureKind.Transient, RateLimitFailureReason.Unavailable);

    private static bool IsThrottle(string code, int status) =>
        status == 429 || ContainsAny(code, new[] { "Throttl", "ThroughputExceeded", "RequestLimitExceeded", "LimitExceeded" })
        || ThrottleCodes.Contains(code);

    private static bool IsTransientServiceCode(string code) => TransientServiceCodes.Contains(code);

    private static bool ContainsAny(string value, IEnumerable<string> markers) =>
        markers.Any(marker => value.Contains(marker, StringComparison.OrdinalIgnoreCase));
}
