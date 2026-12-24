using System.Security.Cryptography;
using System.Text.RegularExpressions;

// Generates the ephemeral lab secrets into the shared Docker volume (/run/fleetsec).
// Nothing is written into the repository: the files only exist inside the container volume, and
// Secure refuses to start unless its JWT key is supplied through JWT_SIGNING_KEY(_FILE).

var outputDir = args.Length > 0
    ? args[0]
    : Environment.GetEnvironmentVariable("FLEETSEC_SECRETS_DIR") ?? "/run/fleetsec";
Directory.CreateDirectory(outputDir);

// Ephemeral HS256 signing key: 48 random bytes (384 bits of key material), regenerated on every up.
var jwtKey = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
WriteSecret(Path.Combine(outputDir, "jwt_signing_key"), jwtKey);

// The synthetic FleetPay credential is intentionally hardcoded in FleetSec.Api.Vulnerable (V-10).
// The lab derives it from that source instead of adding another literal to the repository.
var vulnerableSource = args.Length > 1
    ? args[1]
    : Environment.GetEnvironmentVariable("FLEETSEC_VULNERABLE_SOURCE") ?? "/src/FleetPay.cs";
if (!File.Exists(vulnerableSource))
{
    Console.Error.WriteLine($"FATAL: vulnerable source not found at {vulnerableSource}");
    return 1;
}

var match = Regex.Match(File.ReadAllText(vulnerableSource), "fpk_live_[0-9a-f]{32}");
if (!match.Success)
{
    Console.Error.WriteLine("FATAL: synthetic FleetPay credential pattern not found in the vulnerable source");
    return 1;
}

WriteSecret(Path.Combine(outputDir, "fleetpay_api_key"), match.Value);
Console.WriteLine(
    "fleetsec secrets generated: jwt_signing_key (48 random bytes) and fleetpay_api_key " +
    "(derived from the vulnerable source, value not printed)");
return 0;

static void WriteSecret(string path, string value)
{
    File.WriteAllText(path, value);
    if (!OperatingSystem.IsWindows())
    {
        File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
    }
}
