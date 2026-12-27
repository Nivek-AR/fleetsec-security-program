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
        if (exception is AggregateException aggregate)
        {
            return ClassifyAggregate(aggregate);
        }

        return ClassifySingle(exception);
    }

    private static RateLimitStoreFailure ClassifyAggregate(AggregateException aggregate)
    {
        var failures = aggregate.Flatten().InnerExceptions.Select(Classify).ToList();
        if (failures.Count == 0)
        {
            return new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.Unexpected);
        }

        RateLimitStoreFailure? firstPermanent = null;
        foreach (var failure in failures)
        {
            if (failure.Kind != RateLimitFailureKind.Permanent)
            {
                continue;
            }

            if (failure.Reason == RateLimitFailureReason.AccessDenied)
            {
                return failure;
            }

            firstPermanent ??= failure;
        }

        return firstPermanent ?? failures[0];
    }

    private static RateLimitStoreFailure ClassifySingle(Exception root)
    {
        if (root is AmazonServiceException service)
        {
            var code = service.ErrorCode ?? string.Empty;
            var status = (int)service.StatusCode;

            if (status is 401 or 403 || ContainsAny(code, AccessDeniedMarkers))
            {
                return new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.AccessDenied);
            }

            if (IsThrottle(code, status))
            {
                return new RateLimitStoreFailure(RateLimitFailureKind.Transient, RateLimitFailureReason.Throttled);
            }

            if (IsTransientServiceCode(code) || status is 429 or >= 500)
            {
                return new RateLimitStoreFailure(RateLimitFailureKind.Transient, RateLimitFailureReason.Unavailable);
            }

            // A non-transient service response is a configuration/permission failure and must
            // stay permanent no matter which transport failure may sit in the inner chain.
            if (status != 0 || code.Length > 0)
            {
                return new RateLimitStoreFailure(RateLimitFailureKind.Permanent, RateLimitFailureReason.Configuration);
            }

            var networkCause = FindNetworkCause(service);
            if (networkCause is not null)
            {
                return ClassifyNetwork(networkCause);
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
