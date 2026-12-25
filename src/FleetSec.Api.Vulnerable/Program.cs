using System.Text.Json;
using System.Xml;
using FleetSec.Api.Vulnerable;

// FleetSec.Api.Vulnerable — deliberate vulnerable twin of FleetSec.Api.Secure.
// Same functional surface as Secure; every "V-nn (intentional)" block is a documented weakness
// proved by the Python PoC suite in poc/ and remediated in src/FleetSec.Api.Secure.

var builder = WebApplication.CreateBuilder(args);

builder.Logging.ClearProviders();
builder.Logging.SetMinimumLevel(LogLevel.Trace);
builder.Logging.AddFilter("Microsoft", LogLevel.Warning);
builder.Logging.AddFilter("System", LogLevel.Warning);
builder.Logging.AddJsonConsole();

var app = builder.Build();
Db.Initialize();

var jsonOptions = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
var openApiPath = Path.Combine(AppContext.BaseDirectory, "openapi", "fleetsec-openapi-v1.yaml");
var reportsDir = Path.Combine(AppContext.BaseDirectory, "reports");

// V-11 (intentional): reflects any Origin header and allows credentials.
app.Use(async (ctx, next) =>
{
    var origin = ctx.Request.Headers.Origin.ToString();
    if (!string.IsNullOrEmpty(origin))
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

app.MapGet("/api/v1/health", () => Results.Json(new
{
    status = "ok",
    service = "FleetSec.Api.Vulnerable",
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

    // V-07 (intentional): no throttling, no lockout, unlimited attempts.
    log.LogInformation("auth.login attempt for {Username}", req.Username);
    var user = Db.FindUser(req.Username);
    var hash = user is null ? null : Db.FindPasswordHash(req.Username);
    if (user is null || hash is null || !Passwords.Verify(req.Username, req.Password, hash))
    {
        log.LogWarning("auth.login failed for {Username}", req.Username);
        return Results.Json(new { error = "invalid_credentials" }, statusCode: StatusCodes.Status401Unauthorized);
    }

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
    var principal = Authenticate(ctx);
    return principal is null
        ? Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized)
        : Results.Json(new { id = principal.Id, username = principal.Username, role = principal.Role });
});

// V-13 (intentional): open redirect — any target, including absolute URLs.
app.MapGet("/api/v1/auth/redirect", (string? next) =>
    Results.Redirect(string.IsNullOrEmpty(next) ? "/" : next));

app.MapGet("/api/v1/vehicles", (HttpContext ctx, string? plate) =>
{
    if (Authenticate(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    // V-01 (intentional): the plate filter is concatenated into the SQL text.
    var sql = $"SELECT id, plate, model, driver_id, status FROM vehicles WHERE plate LIKE '%{plate}%'";
    using var conn = Db.Open();
    using var cmd = conn.CreateCommand();
    cmd.CommandText = sql;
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
});

app.MapGet("/api/v1/drivers/{id:int}", (int id, HttpContext ctx, ILogger<Program> log) =>
{
    // V-09 (intentional): no ownership check — any authenticated user reads any driver.
    if (Authenticate(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    var driver = Db.FindDriver(id);
    if (driver is null)
    {
        return Results.Json(new { error = "not_found" }, statusCode: StatusCodes.Status404NotFound);
    }

    LogDriverAccess(log, driver);
    return Results.Json(driver);
});

app.MapGet("/api/v1/reports/download", (HttpContext ctx, string? file) =>
{
    if (Authenticate(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    // V-06 (intentional): the file name is joined without sanitisation.
    var path = Path.Combine(reportsDir, file ?? string.Empty);
    return File.Exists(path)
        ? Results.File(path, "text/csv", Path.GetFileName(path))
        : Results.Json(new { error = "not_found" }, statusCode: StatusCodes.Status404NotFound);
});

app.MapGet("/api/v1/diagnostics/fetch", async (HttpContext ctx, string? url) =>
{
    if (Authenticate(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    // V-03 (intentional): server-side fetch of any URL, internal hosts included.
    if (string.IsNullOrWhiteSpace(url))
    {
        return Results.Json(new { error = "invalid_url" }, statusCode: StatusCodes.Status400BadRequest);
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
});

app.MapPost("/api/v1/telemetry/import", async (HttpContext ctx) =>
{
    if (Authenticate(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    using var reader = new StreamReader(ctx.Request.Body);
    var xml = await reader.ReadToEndAsync();
    try
    {
        // V-04 (intentional): DTD processing with an external resolver is enabled (XXE).
        var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };
        doc.LoadXml(xml);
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
    catch (Exception ex)
    {
        return Results.Json(new { error = "invalid_xml", message = ex.Message }, statusCode: StatusCodes.Status400BadRequest);
    }
});

app.MapPost("/api/v1/users", async (HttpContext ctx, ILogger<Program> log) =>
{
    var principal = Authenticate(ctx);
    if (principal is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    if (principal.Role is not ("supervisor" or "admin"))
    {
        return Results.Json(new { error = "forbidden" }, statusCode: StatusCodes.Status403Forbidden);
    }

    // V-05 (intentional): binds the privilege field straight from the request body.
    var req = await ReadJson<CreateUserRequest>(ctx);
    if (req is null || string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrWhiteSpace(req.Password))
    {
        return Results.Json(new { error = "invalid_request" }, statusCode: StatusCodes.Status400BadRequest);
    }

    var role = string.IsNullOrWhiteSpace(req.Role) ? "driver" : req.Role!;
    var id = Db.InsertUser(req.Username, Passwords.Hash(req.Username, req.Password), role, req.DisplayName ?? req.Username);
    log.LogInformation("users.create id={Id} role={Role}", id, role);
    return Results.Json(new { id, username = req.Username, role }, statusCode: StatusCodes.Status201Created);
});

app.MapGet("/api/v1/admin/users", (HttpContext ctx) =>
{
    var principal = Authenticate(ctx);
    if (principal is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    if (principal.Role != "admin")
    {
        return Results.Json(new { error = "forbidden" }, statusCode: StatusCodes.Status403Forbidden);
    }

    return Results.Json(new { items = Db.ListUsers() });
});

app.MapGet("/api/v1/fleet/payments", async (HttpContext ctx) =>
{
    if (Authenticate(ctx) is null)
    {
        return Results.Json(new { error = "unauthenticated" }, statusCode: StatusCodes.Status401Unauthorized);
    }

    try
    {
        using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(5) };
        using var request = new HttpRequestMessage(HttpMethod.Get, FleetPay.BaseUrl + "/v1/payouts/summary");
        // V-10 (intentional): uses the credential hardcoded in FleetPay.cs.
        request.Headers.Add("X-Api-Key", FleetPay.ApiKey);
        using var response = await http.SendAsync(request);
        var body = await response.Content.ReadAsStringAsync();
        return Results.Json(new { upstream_status = (int)response.StatusCode, upstream = JsonDocument.Parse(body).RootElement.Clone() });
    }
    catch (Exception ex)
    {
        return Results.Json(new { error = "fleetpay_unavailable", message = ex.Message }, statusCode: StatusCodes.Status502BadGateway);
    }
});

app.Run();

AuthPrincipal? Authenticate(HttpContext ctx)
{
    var header = ctx.Request.Headers.Authorization.ToString();
    if (!header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
    {
        return null;
    }

    return Jwt.Validate(header["Bearer ".Length..].Trim());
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
    // V-08 (intentional): personal data is written at every level, including an exception message.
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

internal sealed record CreateUserRequest(string? Username, string? Password, string? DisplayName, string? Role);
