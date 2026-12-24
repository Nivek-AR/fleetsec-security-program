namespace FleetSec.Api.Secure;

internal static class FleetPay
{
    // V-10 remediated: the API credential is supplied only through the environment.
    public static string? ApiKey =>
        Environment.GetEnvironmentVariable("FLEETPAY_API_KEY");

    public static string BaseUrl =>
        Environment.GetEnvironmentVariable("FLEETPAY_URL") ?? "http://fleetpay-sim:8081";
}
