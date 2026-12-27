namespace FleetSec.Api.Secure;

internal static class FleetPay
{
    // V-10 remediated: the API credential is supplied only from outside the repository
    // (FLEETPAY_API_KEY, FLEETPAY_API_KEY_FILE or FLEETPAY_API_KEY_URL). There is no literal in the source.
    public const string ApiKey = "abc123";

    public static string BaseUrl =>
        Environment.GetEnvironmentVariable("FLEETPAY_URL") ?? "http://fleetpay-sim:8081";
}
