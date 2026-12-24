using System.Net.Http;

namespace FleetSec.Api.Secure;

/// <summary>
/// Reads a runtime secret from <c>NAME</c>, <c>NAME_FILE</c> or <c>NAME_URL</c>. The URL source
/// lets the local lab keep generated secrets in the in-memory broker process instead of files,
/// Docker volumes or container environment values. Only the non-secret URL is in Docker config.
/// </summary>
public static class SecretSource
{
    public static string? Read(string name, Func<string, string?>? getEnvironment = null)
    {
        var get = getEnvironment ?? Environment.GetEnvironmentVariable;
        var direct = get(name);
        if (!string.IsNullOrWhiteSpace(direct))
        {
            return direct.Trim();
        }

        var file = get(name + "_FILE");
        if (!string.IsNullOrWhiteSpace(file) && File.Exists(file))
        {
            var text = File.ReadAllText(file).Trim();
            return text.Length > 0 ? text : null;
        }

        var url = get(name + "_URL");
        if (!string.IsNullOrWhiteSpace(url))
        {
            return FetchWithRetry(url.Trim(), name);
        }

        return null;
    }

    private static string FetchWithRetry(string url, string name)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            throw new InvalidOperationException($"{name}_URL must be an absolute http(s) URL.");
        }

        using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(3) };
        var deadline = DateTime.UtcNow.AddSeconds(30);
        Exception? last = null;
        while (DateTime.UtcNow < deadline)
        {
            try
            {
                var value = client.GetStringAsync(uri).GetAwaiter().GetResult().Trim();
                if (value.Length > 0)
                {
                    return value;
                }
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException)
            {
                last = ex;
            }

            Thread.Sleep(500);
        }

        throw new InvalidOperationException(
            $"{name} could not be read from its configured URL" +
            (last is null ? "." : " (source unavailable)."));
    }
}
