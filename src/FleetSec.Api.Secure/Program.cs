using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using FleetSec.Api.Secure;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Console;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;

// FleetSec.Api.Secure — remediated twin of FleetSec.Api.Vulnerable.
// Same functional surface (routes, JSON shapes, seed data, legitimate status codes) with V-01..V-13 fixed.

// P1: an external, strong JWT signing key is mandatory. Secure refuses to start without one.
byte[] signingKey;
try
{
    signingKey = JwtKey.Load();
}
catch (InvalidOperationException ex)
{
    Console.Error.WriteLine($"FATAL: {ex.Message}");
    return 1;
}

Jwt.Configure(signingKey);

var builder = WebApplication.CreateBuilder(args);

builder.WebHost.ConfigureKestrel(options => options.AddServerHeader = false);

builder.Logging.ClearProviders();
builder.Logging.SetMinimumLevel(LogLevel.Trace);
builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
builder.Logging.AddFilter("System", LogLevel.Warning);
builder.Logging.AddJsonConsole();

// Wrap the JSON console logger with the PII-redacting provider decorator.
foreach (var descriptor in builder.Services.Where(d => d.ServiceType == typeof(ILoggerProvider)).ToList())
{
    builder.Services.Remove(descriptor);
}

builder.Services.AddSingleton<ILoggerProvider>(sp =>
    new PiiRedactingLoggerProvider(new ConsoleLoggerProvider(
        sp.GetRequiredService<IOptionsMonitor<ConsoleLoggerOptions>>(),
        sp.GetServices<ConsoleFormatter>())));

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = "fleetsec",
            ValidAudience = "fleetsec-api",
            IssuerSigningKey = new SymmetricSecurityKey(signingKey),
            ValidAlgorithms = new[] { "HS256" },
            ClockSkew = TimeSpan.Zero,
        };
        options.Events = new JwtBearerEvents
        {
            OnChallenge = async context =>
            {
                context.HandleResponse();
                if (context.Response.HasStarted)
                {
                    return;
                }

                context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                context.Response.ContentType = "application/json";
                await context.Response.WriteAsJsonAsync(new { error = "unauthenticated" });
            },
        };
    });
builder.Services.AddAuthorization();

var maxFailedAttempts = int.TryParse(Environment.GetEnvironmentVariable("AUTH_MAX_FAILED_ATTEMPTS"), out var parsedMax) && parsedMax > 0
    ? parsedMax
    : 5;
var lockoutSeconds = int.TryParse(Environment.GetEnvironmentVariable("AUTH_LOCKOUT_SECONDS"), out var parsedLockout) && parsedLockout > 0
    ? parsedLockout
    : 60;
var lockoutTracker = new LoginAttemptTracker(maxFailedAttempts, lockoutSeconds);

var allowedOrigins = (Environment.GetEnvironmentVariable("CORS_ALLOWED_ORIGINS") ?? "https://app.fleetsec.example.test")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
    .ToHashSet(StringComparer.OrdinalIgnoreCase);

var allowedDiagHosts = (Environment.GetEnvironmentVariable("DIAG_ALLOWED_HOSTS") ?? "diag-sim")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
    .ToHashSet(StringComparer.OrdinalIgnoreCase);

var app = builder.Build();
Db.Initialize();

// Dummy hash used when the account does not exist, so a failed login costs the same PBKDF2 work
// (no user enumeration through response time).
var dummyPasswordHash = PasswordHasher.Hash("fleetsec-dummy-password-not-a-real-account");

var jsonOptions = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
var openApiPath = Path.Combine(AppContext.BaseDirectory, "openapi", "fleetsec-openapi-v1.yaml");
var reportsDir = Path.Combine(AppContext.BaseDirectory, "reports");
var platePattern = new Regex(@"^[A-Z0-9-]{3,10}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
var reportFilePattern = new Regex(@"^[a-z0-9][a-z0-9-]*\.csv$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

// V-12 remediation: security headers on every response; Kestrel Server header disabled above.
app.Use(async (ctx, next) =>
{
    var headers = ctx.Response.Headers;
    headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains";
    headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
    headers["X-Content-Type-Options"] = "nosniff";
    headers["X-Frame-Options"] = "DENY";
    headers["Referrer-Policy"] = "no-referrer";
    headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()";
    headers["Cache-Control"] = "no-store";
    await next();
});

// V-11 remediation: allowlisted CORS origins only; unknown origins never reflected.
app.Use(async (ctx, next) =>
{
    var origin = ctx.Request.Headers.Origin.ToString();
    if (!string.IsNullOrEmpty(origin) && allowedOrigins.Contains(origin))
    {
        ctx.Response.Headers["Access-Control-Allow-Origin"] = origin;
        ctx.Response.Headers["Access-Control-Allow-Credentials"] = "true";
        ctx.Response.Headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type";
        ctx.Response.Headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
        ctx.Response.Headers["Vary"] = "Origin";
    }

    if (HttpMethods.IsOptions(ctx.Request.Method))
    {
        ctx.Response.StatusCode = StatusCodes.Status204NoContent;
        return;
    }

    await next();
});

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/api/v1/health", () => Results.Json(new
{
    status = "ok",
    service = "FleetSec.Api.Secure",
    version = "1.0.0",
}));

app.MapGet("/api/v1/openapi.yaml", () =>
    File.Exists(openApiPath)
        ? Results.Text(File.ReadAllText(openApiPath), "application/yaml")
        : Results.Json(new { error = "openapi_spec_missing" }, statusCode: StatusCodes.Status500InternalServerError));

app.MapPost("/api/v1/auth/login", async (HttpContext ctx, ILogger<Program> log) =>
{
    var req = await ReadJson<LoginRequest>(ctx);
    if (req is null || string.IsNullOrEmpty(req.Username) || string.IsNullOrEmpty(req.Password))
    {
        return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);
    }

    log.LogInformation("auth.login attempt for {Username}", req.Username);

    // V-07 remediation: per-username lockout with Retry-After.
    if (lockoutTracker.TryGetLockout(req.Username, out var activeRetryAfter))
    {
        log.LogWarning("auth.login locked for {Username}", req.Username);
        ctx.Response.Headers["Retry-After"] = activeRetryAfter.ToString(CultureInfo.InvariantCulture);
        return Results.Json(
            new { error = "too_many_attempts", retry_after_seconds = activeRetryAfter },
            statusCode: StatusCodes.Status429TooManyRequests);
    }

    var user = Db.FindUser(req.Username);
    var hash = (user is null ? null : Db.FindPasswordHash(req.Username)) ?? dummyPasswordHash;
    var passwordOk = PasswordHasher.Verify(req.Password, hash, out var needsRehash);
    if (user is null || !passwordOk)
    {
        log.LogWarning("auth.login failed for {Username}", req.Username);
        if (lockoutTracker.RecordFailure(req.Username, out var retryAfter))
        {
            ctx.Response.Headers["Retry-After"] = retryAfter.ToString(CultureInfo.InvariantCulture);
            return Results.Json(
                new { error = "too_many_attempts", retry_after_seconds = retryAfter },
                statusCode: StatusCodes.Status429TooManyRequests);
        }

        return Results.Json(new { error = "invalid_credentials" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    if (needsRehash)
    {
        // Stored parameters are below the current defaults: upgrade the hash after a good login.
        Db.UpdatePasswordHash(user.Username, PasswordHasher.Hash(req.Password!));
    }

    lockoutTracker.RecordSuccess(req.Username);
    var token = Jwt.Issue(user.Id, user.Username, user.Role);
    return Results.Json(new
    {
        access_token = token,
        token_type = "Bearer",
        expires_in = 3600,
        role = user.Role,
    });
});

app.MapGet("/api/v1/auth/me", (HttpContext ctx) =>
{
    var principal = CurrentPrincipal(ctx);
    return principal is null
        ? Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized)
        : Results.Json(new { id = principal.Id, username = principal.Username, role = principal.Role });
}).RequireAuthorization();

// V-13 remediation: only safe local redirect targets are accepted.
app.MapGet("/api/v1/auth/redirect", (string? next) =>
{
    var target = string.IsNullOrEmpty(next) ? "/" : next;
    if (!target.StartsWith("/", StringComparison.Ordinal) ||
        target.StartsWith("//", StringComparison.Ordinal) ||
        target.Contains(':'))
    {
        return Results.Json(new { error = "invalid_redirect" }, statusCode: StatusCodes.Status400BadRequest);
    }

    return Results.Redirect(target);
});

app.MapGet("/api/v1/vehicles", (HttpContext ctx, string? plate) =>
{
    if (CurrentPrincipal(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    // V-01 remediation: strict plate allowlist and parameterized SQL.
    if (string.IsNullOrEmpty(plate) || !platePattern.IsMatch(plate))
    {
        return Results.Json(new { error = "invalid_plate" }, statusCode: StatusCodes.Status400BadRequest);
    }

    using var conn = Db.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "SELECT id, plate, model, driver_id, status FROM vehicles WHERE plate LIKE @pattern";
    cmd.Parameters.AddWithValue("@pattern", "%" + plate + "%");
    using var reader = cmd.ExecuteReader();
    var items = new List<VehicleRecord>();
    while (reader.Read())
    {
        items.Add(new VehicleRecord(
            reader.GetInt32(0),
            reader.GetString(1),
            reader.GetString(2),
            reader.GetInt32(3),
            reader.GetString(4)));
    }

    return Results.Json(new { items });
}).RequireAuthorization();

app.MapGet("/api/v1/drivers/{id:int}", (int id, HttpContext ctx, ILogger<Program> log) =>
{
    var principal = CurrentPrincipal(ctx);
    if (principal is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    // V-09 remediation: drivers may only read their own record; supervisor/admin may read any.
    if (principal.Role == "driver")
    {
        if (principal.Id != id)
        {
            return Results.Json(new { error = "forbidden" }, statusCode: StatusCodes.Status403Forbidden);
        }
    }
    else if (principal.Role is not ("supervisor" or "admin"))
    {
        return Results.Json(new { error = "forbidden" }, statusCode: StatusCodes.Status403Forbidden);
    }

    var driver = Db.FindDriver(id);
    if (driver is null)
    {
        return Results.Json(new { error = "not_found" }, statusCode: StatusCodes.Status404NotFound);
    }

    LogDriverAccess(log, driver);
    return Results.Json(driver);
}).RequireAuthorization();

app.MapGet("/api/v1/reports/download", (HttpContext ctx, string? file) =>
{
    if (CurrentPrincipal(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    // V-06 remediation: allowlisted CSV filename and containment inside reportsDir.
    if (string.IsNullOrEmpty(file) || !reportFilePattern.IsMatch(file))
    {
        return Results.Json(new { error = "invalid_file" }, statusCode: StatusCodes.Status400BadRequest);
    }

    string path;
    try
    {
        var reportsRoot = Path.GetFullPath(reportsDir);
        var rootPrefix = reportsRoot.EndsWith(Path.DirectorySeparatorChar.ToString(), StringComparison.Ordinal)
            ? reportsRoot
            : reportsRoot + Path.DirectorySeparatorChar;
        path = Path.GetFullPath(Path.Combine(reportsDir, file));
        if (!path.StartsWith(rootPrefix, StringComparison.Ordinal))
        {
            return Results.Json(new { error = "invalid_file" }, statusCode: StatusCodes.Status400BadRequest);
        }
    }
    catch (Exception)
    {
        return Results.Json(new { error = "invalid_file" }, statusCode: StatusCodes.Status400BadRequest);
    }

    return File.Exists(path)
        ? Results.File(path, "text/csv", Path.GetFileName(path))
        : Results.Json(new { error = "not_found" }, statusCode: StatusCodes.Status404NotFound);
}).RequireAuthorization();

app.MapGet("/api/v1/diagnostics/fetch", async (HttpContext ctx, string? url) =>
{
    if (CurrentPrincipal(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    // V-03 remediation: absolute http/https URL with host allowlist; no IP literals/localhost.
    if (!IsAllowedDiagnosticsUrl(url))
    {
        return Results.Json(new { error = "url_not_allowed" }, statusCode: StatusCodes.Status400BadRequest);
    }

    try
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        using var response = await http.GetAsync(url);
        var body = await response.Content.ReadAsStringAsync();
        return Results.Json(new { url, status = (int)response.StatusCode, body });
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = "fetch_failed", message = ex.Message }, statusCode: StatusCodes.Status502BadGateway);
    }
}).RequireAuthorization();

app.MapPost("/api/v1/telemetry/import", async (HttpContext ctx) =>
{
    if (CurrentPrincipal(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    using var reader = new StreamReader(ctx.Request.Body);
    var xml = await reader.ReadToEndAsync();
    try
    {
        // V-04 remediation: DTD processing prohibited and no external resolver.
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
        };
        var doc = new XmlDocument { XmlResolver = null };
        using (var xmlReader = XmlReader.Create(new StringReader(xml), settings))
        {
            doc.Load(xmlReader);
        }

        var plate = doc.SelectSingleNode("/telemetry/plate")?.InnerText;
        var speed = doc.SelectSingleNode("/telemetry/speed")?.InnerText;
        var odometer = doc.SelectSingleNode("/telemetry/odometer")?.InnerText;
        if (plate is null)
        {
            return Results.Json(new { error = "invalid_xml" }, statusCode: StatusCodes.Status400BadRequest);
        }

        return Results.Json(new
        {
            imported = true,
            plate,
            speed = int.TryParse(speed, out var s) ? s : 0,
            odometer = long.TryParse(odometer, out var o) ? o : 0,
        });
    }
    catch (XmlException)
    {
        return Results.Json(new { error = "invalid_xml" }, statusCode: StatusCodes.Status400BadRequest);
    }
    catch (Exception)
    {
        return Results.Json(new { error = "invalid_xml" }, statusCode: StatusCodes.Status400BadRequest);
    }
}).RequireAuthorization();

app.MapPost("/api/v1/users", async (HttpContext ctx, ILogger<Program> log) =>
{
    var principal = CurrentPrincipal(ctx);
    if (principal is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    if (principal.Role is not ("supervisor" or "admin"))
    {
        return Results.Json(new { error = "forbidden" }, statusCode: StatusCodes.Status403Forbidden);
    }

    using var reader = new StreamReader(ctx.Request.Body);
    var body = await reader.ReadToEndAsync();
    JsonDocument document;
    try
    {
        document = JsonDocument.Parse(body);
    }
    catch (JsonException)
    {
        return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);
    }

    string? username = null;
    string? password = null;
    string? displayName = null;
    using (document)
    {
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);
        }

        // V-05 remediation: reject any attempt to assign a role at creation time.
        foreach (var property in document.RootElement.EnumerateObject())
        {
            if (string.Equals(property.Name, "role", StringComparison.OrdinalIgnoreCase))
            {
                return Results.Json(new { error = "role_not_assignable" }, statusCode: StatusCodes.Status400BadRequest);
            }
        }

        var invalidField = false;
        foreach (var property in document.RootElement.EnumerateObject())
        {
            if (string.Equals(property.Name, "username", StringComparison.OrdinalIgnoreCase))
            {
                if (property.Value.ValueKind == JsonValueKind.String)
                {
                    username = property.Value.GetString();
                }
                else
                {
                    invalidField = true;
                }
            }
            else if (string.Equals(property.Name, "password", StringComparison.OrdinalIgnoreCase))
            {
                if (property.Value.ValueKind == JsonValueKind.String)
                {
                    password = property.Value.GetString();
                }
                else
                {
                    invalidField = true;
                }
            }
            else if (string.Equals(property.Name, "display_name", StringComparison.OrdinalIgnoreCase) ||
                     string.Equals(property.Name, "displayName", StringComparison.OrdinalIgnoreCase))
            {
                if (property.Value.ValueKind == JsonValueKind.String)
                {
                    displayName = property.Value.GetString();
                }
                else
                {
                    invalidField = true;
                }
            }
        }

        if (invalidField)
        {
            return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);
        }
    }

    if (string.IsNullOrWhiteSpace(username) || string.IsNullOrWhiteSpace(password))
    {
        return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);
    }

    const string role = "driver";
    var id = Db.InsertUser(username, PasswordHasher.Hash(password), role, displayName ?? username);
    log.LogInformation("users.create id={Id} role={Role}", id, role);
    return Results.Json(new { id, username, role }, statusCode: StatusCodes.Status201Created);
}).RequireAuthorization();

app.MapGet("/api/v1/admin/users", (HttpContext ctx) =>
{
    var principal = CurrentPrincipal(ctx);
    if (principal is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    if (principal.Role != "admin")
    {
        return Results.Json(new { error = "forbidden" }, statusCode: StatusCodes.Status403Forbidden);
    }

    return Results.Json(new { items = Db.ListUsers() });
}).RequireAuthorization();

app.MapGet("/api/v1/fleet/payments", async (HttpContext ctx) =>
{
    if (CurrentPrincipal(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    // V-10 remediation: credential comes from FLEETPAY_API_KEY, never from source.
    var apiKey = FleetPay.ApiKey;
    if (string.IsNullOrWhiteSpace(apiKey))
    {
        return Results.Json(new { error = "fleetpay_not_configured" }, statusCode: StatusCodes.Status500InternalServerError);
    }

    try
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        using var request = new HttpRequestMessage(HttpMethod.Get, FleetPay.BaseUrl + "/v1/payouts/summary");
        request.Headers.Add("X-Api-Key", apiKey);
        using var response = await http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        return Results.Json(new { upstream_status = (int)response.StatusCode, upstream = JsonDocument.Parse(body).RootElement.Clone() });
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = "fleetpay_unavailable", message = ex.Message }, statusCode: StatusCodes.Status502BadGateway);
    }
}).RequireAuthorization();

app.Run();
return 0;

AuthPrincipal? CurrentPrincipal(HttpContext ctx)
{
    if (ctx.User.Identity?.IsAuthenticated != true)
    {
        return null;
    }

    var sub = ctx.User.FindFirst("sub")?.Value;
    var username = ctx.User.FindFirst("username")?.Value;
    var role = ctx.User.FindFirst("role")?.Value;
    if (sub is null || username is null || role is null ||
        !int.TryParse(sub, NumberStyles.Integer, CultureInfo.InvariantCulture, out var id))
    {
        return null;
    }

    return new AuthPrincipal(id, username, role);
}

async Task<T?> ReadJson<T>(HttpContext ctx)
{
    try
    {
        return await JsonSerializer.DeserializeAsync<T>(ctx.Request.Body, jsonOptions);
    }
    catch (JsonException)
    {
        return default;
    }
}

bool IsAllowedDiagnosticsUrl(string? raw)
{
    if (string.IsNullOrWhiteSpace(raw))
    {
        return false;
    }

    if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri))
    {
        return false;
    }

    if (!string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
        !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
    {
        return false;
    }

    var host = uri.Host;
    if (string.IsNullOrWhiteSpace(host))
    {
        return false;
    }

    var normalizedHost = host.TrimEnd('.');
    if (string.Equals(normalizedHost, "localhost", StringComparison.OrdinalIgnoreCase) ||
        normalizedHost.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
    {
        return false;
    }

    if (uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6)
    {
        return false;
    }

    var hostForIp = host.Trim('[', ']');
    if (IPAddress.TryParse(hostForIp, out _))
    {
        return false;
    }

    return allowedDiagHosts.Contains(normalizedHost);
}

static void LogDriverAccess(ILogger logger, DriverRecord driver)
{
    // Same event text and levels as Vulnerable; the provider decorator redacts the payload.
    var payload =
        $"{{\"driver_id\":{driver.Id},\"full_name\":\"{driver.FullName}\",\"document\":\"{driver.Document}\"," +
        $"\"email\":\"{driver.Email}\",\"phone\":\"{driver.Phone}\"}}";
    logger.LogTrace("driver.access level=TRACE payload={Payload}", payload);
    logger.LogDebug("driver.access level=DEBUG payload={Payload}", payload);
    logger.LogInformation("driver.access level=INFO payload={Payload}", payload);
    logger.LogWarning("driver.access level=WARN payload={Payload}", payload);
    logger.LogError(
        new InvalidOperationException("driver.access simulated failure payload=" + payload),
        "driver.access level=ERROR payload={Payload}",
        payload);
}

internal sealed record LoginRequest(string? Username, string? Password);

internal sealed class LoginAttemptTracker
{
    private readonly object _gate = new();
    private readonly Dictionary<string, AttemptState> _states = new(StringComparer.Ordinal);
    private readonly int _maxFailedAttempts;
    private readonly TimeSpan _lockoutWindow;

    public LoginAttemptTracker(int maxFailedAttempts, int lockoutSeconds)
    {
        _maxFailedAttempts = Math.Max(1, maxFailedAttempts);
        _lockoutWindow = TimeSpan.FromSeconds(Math.Max(1, lockoutSeconds));
    }

    public bool TryGetLockout(string username, out int retryAfterSeconds)
    {
        lock (_gate)
        {
            if (_states.TryGetValue(username, out var state))
            {
                var now = DateTimeOffset.UtcNow;
                if (state.LockedUntil is { } until)
                {
                    if (until > now)
                    {
                        retryAfterSeconds = Math.Max(1, (int)Math.Ceiling((until - now).TotalSeconds));
                        return true;
                    }

                    _states.Remove(username);
                }
            }
        }

        retryAfterSeconds = 0;
        return false;
    }

    public bool RecordFailure(string username, out int retryAfterSeconds)
    {
        lock (_gate)
        {
            var now = DateTimeOffset.UtcNow;
            _states.TryGetValue(username, out var state);
            if (state?.LockedUntil is { } until && until <= now)
            {
                state = null;
            }

            var failedAttempts = (state?.FailedAttempts ?? 0) + 1;
            if (failedAttempts >= _maxFailedAttempts)
            {
                _states[username] = new AttemptState(failedAttempts, now.Add(_lockoutWindow));
                retryAfterSeconds = Math.Max(1, (int)Math.Ceiling(_lockoutWindow.TotalSeconds));
                return true;
            }

            _states[username] = new AttemptState(failedAttempts, null);
            retryAfterSeconds = 0;
            return false;
        }
    }

    public void RecordSuccess(string username)
    {
        lock (_gate)
        {
            _states.Remove(username);
        }
    }

    private sealed record AttemptState(int FailedAttempts, DateTimeOffset? LockedUntil);
}
