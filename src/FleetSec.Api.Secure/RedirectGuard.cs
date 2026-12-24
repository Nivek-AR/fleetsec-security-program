namespace FleetSec.Api.Secure;

public static class RedirectGuard
{
    /// <summary>
    /// V-13: accepts only local absolute paths. Browsers normalise "\\" to "/", so backslashes,
    /// repeated leading slashes, percent-encoded separators/control characters (decoded up to two
    /// levels) and any scheme or absolute URL are rejected.
    /// </summary>
    public static bool IsSafeLocal(string? candidate, out string target)
    {
        target = "/";
        var value = string.IsNullOrEmpty(candidate) ? "/" : candidate;

        var decoded = value;
        for (var pass = 0; pass < 2; pass++)
        {
            var next = Uri.UnescapeDataString(decoded);
            if (string.Equals(next, decoded, StringComparison.Ordinal))
            {
                break;
            }

            decoded = next;
        }

        if (decoded.Contains('%'))
        {
            return false;
        }

        if (!decoded.StartsWith('/') || decoded.Contains("//", StringComparison.Ordinal))
        {
            return false;
        }

        if (decoded.Contains('\\') || decoded.Contains(':'))
        {
            return false;
        }

        foreach (var ch in decoded)
        {
            if (char.IsControl(ch))
            {
                return false;
            }
        }

        var pathOnly = decoded.Split('?', 2)[0].Split('#', 2)[0];
        foreach (var segment in pathOnly.Split('/'))
        {
            if (segment is ".." or ".")
            {
                return false;
            }
        }

        target = value;
        return true;
    }
}
