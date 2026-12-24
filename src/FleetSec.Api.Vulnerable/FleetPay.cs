namespace FleetSec.Api.Vulnerable;

internal static class FleetPay
{
    // V-10 (intentional): synthetic credential hardcoded in the source. It is only valid against the
    // simulated fleetpay-sim service of the local compose stack (see docs/secrets-policy.md).
    public const string ApiKey = "fpk_live_5d41402abc4b2a76b9719d911017c592";

    public static string BaseUrl =>
        Environment.GetEnvironmentVariable("FLEETPAY_URL") ?? "http://fleetpay-sim:8080";
}
