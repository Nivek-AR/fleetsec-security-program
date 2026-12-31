using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using FleetSec.Api.Secure;
using FleetSec.Api.Secure.RateLimiting;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Data.Sqlite;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.Diagnostics;
using Microsoft.AspNetCore.HttpOverrides;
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

AccountKeyHasher accountKeyHasher;
try
{
    accountKeyHasher = AccountKeyHasher.Load(signingKey);
}
catch (InvalidOperationException ex)
{
    Console.Error.WriteLine($"FATAL: {ex.Message}");
    return 1;
}

var builder = WebApplication.CreateBuilder(args);

var forwardedHeadersConfig = ForwardedHeadersConfig.FromEnvironment();
if (forwardedHeadersConfig is not null)
{
    builder.Services.Configure<ForwardedHeadersOptions>(options => forwardedHeadersConfig.ApplyTo(options));
}

builder.WebHost.ConfigureKestrel(ApiTransportLimits.Configure);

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

// Keep framework data-protection keys ephemeral in memory (no key files in the container layer).
builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();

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
builder.Services.Configure<KeyManagementOptions>(options => options.XmlRepository = new InMemoryXmlRepository());
var rateLimitOptions = RateLimitOptions.FromEnvironment();
builder.Services.AddSingleton<IRateLimitStore>(sp =>
    RateLimiter.CreateStore(
        rateLimitOptions,
        sp.GetRequiredService<ILoggerFactory>().CreateLogger("RateLimitStore")));
builder.Services.AddHostedService(sp =>
    new RateLimitReadinessMonitor(sp.GetRequiredService<IRateLimitStore>(), rateLimitOptions));

var allowedOrigins = (Environment.GetEnvironmentVariable("CORS_ALLOWED_ORIGINS") ?? "https://app.fleetsec.example.test")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
    .ToHashSet(StringComparer.OrdinalIgnoreCase);

var allowedDiagHosts = (Environment.GetEnvironmentVariable("DIAG_ALLOWED_HOSTS") ?? "diag-sim")
    .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
    .ToHashSet(StringComparer.OrdinalIgnoreCase);

var app = builder.Build();
if (forwardedHeadersConfig is not null)
{
    app.UseForwardedHeaders();
}

var rateLimitStore = app.Services.GetRequiredService<IRateLimitStore>();
var rateLimiter = new RateLimiter(
    rateLimitStore,
    rateLimitOptions,
    accountKeyHasher,
    app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("RateLimiter"));
Db.Initialize();

// Dummy hash used when the account does not exist, so a failed login costs the same PBKDF2 work
// (no user enumeration through response time).
var dummyPasswordHash = PasswordHasher.Hash("fleetsec-dummy-password-not-a-real-account");

var jsonOptions = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
var openApiPath = Path.Combine(AppContext.BaseDirectory, "openapi", "fleetsec-openapi-v1.yaml");
var reportsDir = Path.Combine(AppContext.BaseDirectory, "reports");
var platePattern = new Regex(@"^[A-Z0-9-]{3,10}$", RegexOptions.Compiled | RegexOptions.CultureInvariant);
var reportFilePattern = new Regex(@"^[a-z0-9][a-z0-9-]*\.csv$", RegexOptions.Compiled | RegexOptions.CultureInvariant);

// Unhandled errors return a generic JSON body: no stack traces, file paths or exception text.
app.UseExceptionHandler(errorApp => errorApp.Run(async errorContext =>
{
    var exception = errorContext.Features.Get<IExceptionHandlerFeature>()?.Error;
    if (exception is BadHttpRequestException badRequest)
    {
        errorContext.Response.StatusCode = badRequest.StatusCode;
        return;
    }

    errorContext.Response.StatusCode = StatusCodes.Status500InternalServerError;
    errorContext.Response.ContentType = "application/json";
    await errorContext.Response.WriteAsJsonAsync(new { error = "internal_error" });
}));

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

app.UseRouting();

// Rule 3: SQL Injection indicator telemetry on /api/v1 query-string values. Logging only:
// the request continues to authentication/authorization and the response is never modified.
var sqlInjectionLogger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("FleetSec.Security.SqlInjection");
app.Use(async (ctx, next) =>
{
    SqlInjectionTelemetry.LogRequest(ctx, sqlInjectionLogger);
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

app.MapGet("/api/v1/health/live", () => Results.Json(new
{
    status = "ok",
    service = "FleetSec.Api.Secure",
    version = "1.0.0",
}));

app.MapGet("/api/v1/health/ready", () =>
{
    var readiness = rateLimitStore is IRateLimitReadinessProvider provider
        ? provider.GetReadiness()
        : RateLimitReadiness.Ready();
    var body = new
    {
        status = readiness.Status,
        ready = readiness.IsReady,
        service = "FleetSec.Api.Secure",
        version = "1.0.0",
    };
    return readiness.IsReady
        ? Results.Json(body)
        : Results.Json(body, statusCode: StatusCodes.Status503ServiceUnavailable);
});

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

    var clientIp = ForwardedHeadersConfig.ResolveClientIp(ctx);
    var accountHash = rateLimiter.HashAccount(req.Username);

    // V-07 remediation: independent progressive, temporary per-IP, per-IP+account and
    // per-account layers (account key is HMAC-protected, shared across IPs). The global volume
    // layer is detection-only and never rejects a login. All 429/401 responses are identical for
    // existing and non-existing accounts: no enumeration.
    var attempt = await rateLimiter.RegisterAttemptAsync(clientIp, ctx.RequestAborted);
    if (!attempt.Allowed)
    {
        return TooManyAttempts(ctx, log, attempt);
    }

    var ipAccountBlocked = await rateLimiter.CheckIpAccountAsync(clientIp, accountHash, ctx.RequestAborted);
    if (!ipAccountBlocked.Allowed)
    {
        return TooManyAttempts(ctx, log, ipAccountBlocked);
    }

    var accountBlocked = await rateLimiter.CheckAccountAsync(accountHash, ctx.RequestAborted);
    if (!accountBlocked.Allowed)
    {
        return TooManyAttempts(ctx, log, accountBlocked);
    }

    var user = Db.FindUser(req.Username);
    var hash = (user is null ? null : Db.FindPasswordHash(req.Username)) ?? dummyPasswordHash;
    var passwordOk = PasswordHasher.Verify(req.Password, hash, out var needsRehash);
    if (user is null || !passwordOk)
    {
        var ipAccountFailure = await rateLimiter.RegisterIpAccountFailureAsync(clientIp, accountHash, ctx.RequestAborted);
        var accountFailure = await rateLimiter.RegisterAccountFailureAsync(accountHash, ctx.RequestAborted);
        log.LogWarning("auth.login failed acct={Acct}", accountHash);
        var failure = CombineFailures(ipAccountFailure, accountFailure);
        return failure.Allowed
            ? Results.Json(new { error = "invalid_credentials" }, statusCode: StatusCodes.Status401Unauthorized)
            : TooManyAttempts(ctx, log, failure);
    }

    if (needsRehash)
    {
        // Stored parameters are below the current defaults: upgrade the hash after a good login.
        Db.UpdatePasswordHash(user.Username, PasswordHasher.Hash(req.Password!));
    }

    await rateLimiter.ResetAfterSuccessAsync(clientIp, accountHash, ctx.RequestAborted);
    log.LogInformation("auth.login ok acct={Acct} role={Role}", accountHash, user.Role);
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

// V-13 remediation: only safe local redirect targets are accepted. Backslash variants ("/\evil"),
// repeated slashes, percent-encoded separators/control characters and any scheme are rejected.
app.MapGet("/api/v1/auth/redirect", (string? next) =>
{
    if (!RedirectGuard.IsSafeLocal(next, out var target))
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

    // V-03 remediation: allowlisted absolute http/https URL, no IP literals/localhost, and no
    // automatic redirect following: every redirect hop is re-validated with the same allowlist.
    var result = await DiagnosticsClient.FetchAsync(url!, allowedDiagHosts, cancellationToken: ctx.RequestAborted);
    return result.Outcome switch
    {
        FetchOutcome.UrlNotAllowed => Results.Json(new { error = "url_not_allowed" }, statusCode: StatusCodes.Status400BadRequest),
        FetchOutcome.Ok => Results.Json(new { url = result.Url, status = result.Status, body = result.Body }),
        _ => Results.Json(new { error = "fetch_failed" }, statusCode: StatusCodes.Status502BadGateway),
    };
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
    int id;
    try
    {
        id = Db.InsertUser(username, PasswordHasher.Hash(password), role, displayName ?? username);
    }
    catch (SqliteException ex) when (SqliteErrors.IsUniqueConstraintViolation(ex))
    {
        log.LogInformation("users.create conflict");
        return Results.Json(new { error = "username_taken" }, statusCode: StatusCodes.Status409Conflict);
    }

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
        using var http = OutboundHttp.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, FleetPay.BaseUrl + "/v1/payouts/summary");
        request.Headers.Add("X-Api-Key", apiKey);
        using var response = await http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        return Results.Json(new { upstream_status = (int)response.StatusCode, upstream = JsonDocument.Parse(body).RootElement.Clone() });
    }
    catch (Exception)
    {
        return Results.Json(new { error = "fleetpay_unavailable" }, statusCode: StatusCodes.Status502BadGateway);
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

static void LogDriverAccess(ILogger logger, DriverRecord driver)
{
    // P6: Secure never builds a log message with personal data. Only the non-sensitive identifier
    // (driver_id) is logged at every level; the redacting logger provider stays as a backup for
    // accidental leaks (unit tested at every level, in exceptions and in scopes).
    logger.LogTrace("driver.access level=TRACE driver_id={DriverId}", driver.Id);
    logger.LogDebug("driver.access level=DEBUG driver_id={DriverId}", driver.Id);
    logger.LogInformation("driver.access level=INFO driver_id={DriverId}", driver.Id);
    logger.LogWarning("driver.access level=WARN driver_id={DriverId}", driver.Id);
    logger.LogError(
        new InvalidOperationException($"driver.access simulated failure driver_id={driver.Id}"),
        "driver.access level=ERROR driver_id={DriverId}",
        driver.Id);
}

IResult TooManyAttempts(HttpContext ctx, ILogger log, RateLimitDecision decision)
{
    ctx.Response.Headers["Retry-After"] = decision.RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
    log.LogWarning("auth.login throttled rule={Rule} retry_after={RetryAfter}", decision.RuleName, decision.RetryAfterSeconds);
    return Results.Json(
        new { error = "too_many_attempts", retry_after_seconds = decision.RetryAfterSeconds },
        statusCode: StatusCodes.Status429TooManyRequests);
}

static RateLimitDecision CombineFailures(RateLimitDecision first, RateLimitDecision second)
{
    if (first.Allowed && second.Allowed)
    {
        return first;
    }

    if (!first.Allowed && !second.Allowed)
    {
        return first.RetryAfterSeconds >= second.RetryAfterSeconds ? first : second;
    }

    return !first.Allowed ? first : second;
}

internal sealed record LoginRequest(string? Username, string? Password);
