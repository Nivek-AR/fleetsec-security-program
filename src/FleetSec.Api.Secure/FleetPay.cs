namespace FleetSec.Api.Secure;

internal static class FleetPay
{
    // V-10 remediated: the API credential is supplied only from outside the repository
    // (FLEETPAY_API_KEY or FLEETPAY_API_KEY_FILE). There is no literal in the source.
    public static string? ApiKey
    {
        get
        {
            var value = Environment.GetEnvironmentVariable("FLEETPAY_API_KEY");
            if (!string.IsNullOrWhiteSpace(value))
            {
                return value.Trim();
            }

            var file = Environment.GetEnvironmentVariable("FLEETPAY_API_KEY_FILE");
            if (!string.IsNullOrWhiteSpace(file) && File.Exists(file))
            {
                var text = File.ReadAllText(file).Trim();
                return text.Length > 0 ? text : null;
            }

            return null;
        }
    }

    public static string BaseUrl =>
        Environment.GetEnvironmentVariable("FLEETPAY_URL") ?? "http://fleetpay-sim:8081";
}
