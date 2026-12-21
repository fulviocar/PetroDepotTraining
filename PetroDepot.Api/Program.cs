using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.Data;
using Microsoft.Data.Sqlite;
using Microsoft.IdentityModel.Tokens;
using Newtonsoft.Json;
using PetroDepot.Api.Models;
using PetroDepot.Api.Security;
using System.Diagnostics;
using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Identity;
using PetroDepot.Api.Models;


var builder = WebApplication.CreateBuilder(args);



builder.Services.AddSingleton<
    IPasswordHasher<OperatorAccount>,
    PasswordHasher<OperatorAccount>>();

builder.Services.AddHttpClient();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();


var jwtKey = builder.Configuration["Jwt:Key"]!;
var jwtIssuer = builder.Configuration["Jwt:Issuer"]!;
var jwtAudience = builder.Configuration["Jwt:Audience"]!;

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.TokenValidationParameters =
            new TokenValidationParameters
            {
                ValidateIssuer = true,
                ValidIssuer = jwtIssuer,

                ValidateAudience = true,
                ValidAudience = jwtAudience,

                ValidateIssuerSigningKey = true,
                IssuerSigningKey = new SymmetricSecurityKey(
                    Encoding.UTF8.GetBytes(jwtKey)),

                ValidateLifetime = true,
                ClockSkew = TimeSpan.Zero
            };
    });

builder.Services.AddAuthorization();

/*
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowEverything", policy =>
    {
        policy
            .AllowAnyOrigin()
            .AllowAnyMethod()
            .AllowAnyHeader();
    });
});
*/

builder.Services.AddCors(options =>
{
    options.AddPolicy("PetroDepotWeb", policy =>
    {
        policy
            .WithOrigins("http://localhost:5080")
            .WithMethods("GET", "POST", "PUT", "DELETE")
            .WithHeaders("Content-Type", "Authorization");
    });
});

var app = builder.Build();

app.UseCors("AllowEverything");

app.UseAuthentication();
app.UseAuthorization();

// app.UseDeveloperExceptionPage(); // Lab: verbose errors / misconfiguration

if (app.Environment.IsDevelopment())
{
    app.UseDeveloperExceptionPage();
}
else
{
    app.UseExceptionHandler();
    app.UseHsts();
}

app.Use(async (context, next) =>
{
    Console.WriteLine("in!!!!!");

    context.Response.Headers.Append(
        "X-Content-Type-Options", "nosniff");

    context.Response.Headers.Append(
        "X-Frame-Options", "DENY");

    context.Response.Headers.Append(
        "Referrer-Policy", "strict-origin-when-cross-origin");

    context.Response.Headers.Append(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()");

    context.Response.Headers.Append(
        "Content-Security-Policy",
        "default-src 'self'; " +
        "object-src 'none'; " +
        "base-uri 'self'; " +
        "frame-ancestors 'none'");

    await next();
});


// app.UseSwagger();
// app.UseSwaggerUI(); // exposed without authentication in this training build

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}


// The API is the only application component that owns and accesses the SQLite database.
var webProjectPath = Path.GetFullPath(Path.Combine(app.Environment.ContentRootPath, "..", "PetroDepot.Web"));
var dbPath = Path.Combine(webProjectPath, "petrodepot.db");
var cs = new SqliteConnectionStringBuilder { DataSource = dbPath }.ToString();

using (var c = new SqliteConnection(cs))
{
    c.Open();
    using var cmd = c.CreateCommand();
    cmd.CommandText = @"
CREATE TABLE IF NOT EXISTS Trucks(Id INTEGER PRIMARY KEY, Plate TEXT, Carrier TEXT);
CREATE TABLE IF NOT EXISTS Visits(Id INTEGER PRIMARY KEY, Plate TEXT, Driver TEXT, Product TEXT, Status TEXT, Arrival TEXT, AssignedOperator TEXT);
CREATE TABLE IF NOT EXISTS Documents(Id INTEGER PRIMARY KEY, VisitId INTEGER, FileName TEXT, Owner TEXT);
CREATE TABLE IF NOT EXISTS ExciseRecords(Id INTEGER PRIMARY KEY, VisitId INTEGER, ProductCode TEXT, QuantityLitres REAL, ExciseAmount REAL);

CREATE TABLE IF NOT EXISTS Operators (
    Id TEXT PRIMARY KEY,
    Username TEXT NOT NULL UNIQUE,
    PasswordHash TEXT NOT NULL
);

INSERT OR IGNORE INTO Trucks VALUES(1,'AB123CD','Trasporti Rossi'),(2,'EF456GH','Logistica Blu');
INSERT OR IGNORE INTO Visits VALUES(1,'AB123CD','Mario Rossi','Gasolio','IN_DEPOT','2026-12-18 08:15', 'operator1'),(2,'EF456GH','Luca Bianchi','Benzina','EXPECTED','2026-12-18 09:00', 'operator2');
INSERT OR IGNORE INTO Documents VALUES(1,1,'waybill-1.txt','mario'),(2,2,'certificate-2.txt','luca');
INSERT OR IGNORE INTO ExciseRecords VALUES(1,1,'GASOLIO',32000,12000),(2,2,'BENZINA',24000,11000);"
;
    cmd.ExecuteNonQuery();
}

app.MapGet("/api/visits", () =>
{
    using var c = new SqliteConnection(cs); c.Open();
    using var q = c.CreateCommand();
    q.CommandText = "SELECT Id,Plate,Driver,Product,Status,Arrival FROM Visits ORDER BY Id";
    using var r = q.ExecuteReader();
    var rows = new List<object>();
    while (r.Read()) rows.Add(new { id = r.GetInt32(0), plate = r.GetString(1), driver = r.GetString(2), product = r.GetString(3), status = r.GetString(4), arrival = r.GetString(5) });
    return Results.Ok(rows);
});

/*
// LAB SQLi: dynamic SQL concatenation. Try ?plate=' OR 1=1 -- 
app.MapGet("/api/visits/search", (string plate) =>
{
    using var c = new SqliteConnection(cs); c.Open();
    using var q = c.CreateCommand();
    q.CommandText = $"SELECT Id,Plate,Driver,Product,Status,Arrival FROM Visits WHERE Plate LIKE '%{plate}%'";
    using var r = q.ExecuteReader();
    var rows = new List<object>();
    while (r.Read()) rows.Add(new { id = r.GetInt32(0), plate = r.GetString(1), driver = r.GetString(2), product = r.GetString(3), status = r.GetString(4), arrival = r.GetString(5) });
    return Results.Ok(rows);
});
*/


app.MapGet("/api/visits/search", (string plate) =>
{
    using var c = new SqliteConnection(cs);
    c.Open();

    using var q = c.CreateCommand();

    // SQL statement with a parameter
    q.CommandText =
        "SELECT Id,Plate,Driver,Product,Status " +
        "FROM Visits WHERE Plate LIKE $plate";

    // Bind user input as data, not SQL syntax
    q.Parameters.AddWithValue("$plate", $"%{plate}%");

    using var r = q.ExecuteReader();

    var rows = new List<object>();

    while (r.Read())
    {
        rows.Add(new
        {
            id = r.GetInt32(0),
            plate = r.GetString(1),
            driver = r.GetString(2),
            product = r.GetString(3),
            status = r.GetString(4)
        });
    }

    return Results.Ok(rows);
});


// Used by the MVC application. Deliberately no authentication/authorization in this training baseline.
app.MapPost("/api/visits/{id:int}/depart", (int id) =>
{
    using var c = new SqliteConnection(cs); c.Open();
    using var q = c.CreateCommand();
    q.CommandText = "UPDATE Visits SET Status='DEPARTED' WHERE Id=$id";
    q.Parameters.AddWithValue("$id", id);
    if (q.ExecuteNonQuery() == 0) return Results.NotFound();
    return Results.Ok(new { updated = id, status = "DEPARTED" });
});

app.MapPost("/api/visits/{id:int}/driver", (int id, DriverUpdate body) =>
{
    using var c = new SqliteConnection(cs); c.Open();
    using var q = c.CreateCommand();
    q.CommandText = "UPDATE Visits SET Driver=$driver WHERE Id=$id";
    q.Parameters.AddWithValue("$driver", body.Driver ?? "");
    q.Parameters.AddWithValue("$id", id);
    if (q.ExecuteNonQuery() == 0) return Results.NotFound();
    return Results.Ok(new { updated = id });
});

// LAB Broken Access Control / IDOR: no identity or visit-level authorization check.
app.MapGet("/api/documents/{id:int}", (int id) => { using var c=new SqliteConnection(cs); c.Open(); using var q=c.CreateCommand(); q.CommandText="SELECT Id,VisitId,FileName,Owner FROM Documents WHERE Id=$id"; q.Parameters.AddWithValue("$id",id); using var r=q.ExecuteReader(); if(!r.Read()) return Results.NotFound(); return Results.Ok(new { id=r.GetInt32(0), visitId=r.GetInt32(1), fileName=r.GetString(2), owner=r.GetString(3), content="Training document content" }); });

// LAB mass data exposure / IDOR: caller can request any visit by changing the ID.
// app.MapGet("/api/visits/{id:int}", (int id) => { using var c=new SqliteConnection(cs); c.Open(); using var q=c.CreateCommand(); q.CommandText="SELECT Id,Plate,Driver,Product,Status FROM Visits WHERE Id=$id"; q.Parameters.AddWithValue("$id",id); using var r=q.ExecuteReader(); if (!r.Read()) return Results.NotFound(); return Results.Ok(new { id=r.GetInt32(0), plate=r.GetString(1), driver=r.GetString(2), product=r.GetString(3), status=r.GetString(4) }); });

// LAB mass assignment: binds a broad object and updates fields without an allow-list.
app.MapPut("/api/visits/{id:int}", (int id, Dictionary<string, object> body) => { using var c=new SqliteConnection(cs); c.Open(); using var q=c.CreateCommand(); var assignments=string.Join(",",body.Keys.Select(k=>$"{k}=@{k}")); q.CommandText=$"UPDATE Visits SET {assignments} WHERE Id=@id"; foreach(var item in body) q.Parameters.AddWithValue("@"+item.Key, item.Value?.ToString() ?? ""); q.Parameters.AddWithValue("@id",id); q.ExecuteNonQuery(); return Results.Ok(new { updated=id, fields=body.Keys }); });

// LAB Path Traversal: untrusted file path is joined to upload root without canonical validation.
app.MapGet("/api/files", (string file) => { var path=Path.Combine(webProjectPath,"wwwroot","uploads",file); return File.Exists(path) ? Results.File(path,"application/octet-stream") : Results.NotFound(new { resolvedPath=path }); });

// LAB Command Injection: shell command contains untrusted input.
app.MapPost("/api/automation/diagnostics", async (string command) => { var windows=OperatingSystem.IsWindows(); var p=new ProcessStartInfo(windows?"cmd.exe":"/bin/sh") { Arguments=windows?"/c echo "+command:"-c \"echo "+command+"\"", UseShellExecute=false, RedirectStandardOutput=true }; using var proc=Process.Start(p)!; var output=await proc.StandardOutput.ReadToEndAsync(); await proc.WaitForExitAsync(); return Results.Ok(new { output }); });

// LAB SSRF: URL supplied by caller is fetched without destination restrictions.
app.MapGet("/api/camera/proxy", async (string url, IHttpClientFactory factory) => { var response=await factory.CreateClient().GetAsync(url); return Results.Text(await response.Content.ReadAsStringAsync()); });

// LAB unsafe deserialization: incoming JSON controls .NET type metadata.
app.MapPost("/api/telemetry/import", ([Microsoft.AspNetCore.Mvc.FromBody] string json) => { var obj=JsonConvert.DeserializeObject<object>(json,new JsonSerializerSettings { TypeNameHandling=TypeNameHandling.All }); return Results.Ok(new { value=obj?.ToString() }); });

// LAB sensitive information exposure: returns configuration secrets from appsettings.
app.MapGet("/api/diagnostics/config", (IConfiguration config) => Results.Ok(new { apiKey=config["DepotSettings:AutomationApiKey"], cameraPassword=config["DepotSettings:CameraPassword"] }));

/*
app.MapGet("/api/visits/{id:int}", (int id) =>
{
    using var c = new SqliteConnection(cs);
    c.Open();

    using var q = c.CreateCommand();

    q.CommandText = """
        SELECT Id, Plate, Driver, Product, Status
        FROM Visits
        WHERE Id = $id
        """;

    q.Parameters.AddWithValue("$id", id);

    using var r = q.ExecuteReader();

    if (!r.Read())
        return Results.NotFound();

    var visit = new
    {
        id = r.GetInt32(0),
        plate = r.GetString(1),
        driver = r.GetString(2),
        product = r.GetString(3),
        status = r.GetString(4)
    };

    return Results.Ok(visit);
});
*/

app.MapGet("/api/visits/{id:int}",
    (int id, ClaimsPrincipal user) =>
    {
        // Get identity from the authenticated principal
        var operatorId = user.FindFirst(
            ClaimTypes.NameIdentifier)?.Value;

        if (string.IsNullOrWhiteSpace(operatorId))
            return Results.Unauthorized();

        using var c = new SqliteConnection(cs);
        c.Open();

        using var q = c.CreateCommand();

        q.CommandText = """
        SELECT Id, Plate, Driver, Product, Status,
               AssignedOperator
        FROM Visits
        WHERE Id = $id
        """;

        q.Parameters.AddWithValue("$id", id);

        using var r = q.ExecuteReader();

        if (!r.Read())
            return Results.NotFound();

        var assignedOperator = r.GetString(5);

        // Authorization check
        if (assignedOperator != operatorId)
            return Results.Forbid();

        var visit = new
        {
            id = r.GetInt32(0),
            plate = r.GetString(1),
            driver = r.GetString(2),
            product = r.GetString(3),
            status = r.GetString(4)
        };

        return Results.Ok(visit);

    })
.RequireAuthorization();


/*
app.MapPost("/api/auth/login", (LoginRequest request) =>
{
    string operatorId;

    if (request.Username == "operator1" &&
        request.Password == "Depot123!")
    {
        operatorId = "operator1";
    }
    else if (request.Username == "operator2" &&
             request.Password == "Depot456!")
    {
        operatorId = "operator2";
    }
    else
    {
        return Results.Unauthorized();
    }

    var claims = new[]
    {
        new Claim(
            ClaimTypes.NameIdentifier,
            operatorId),

        new Claim(
            ClaimTypes.Name,
            operatorId)
    };

    var credentials = new SigningCredentials(
        new SymmetricSecurityKey(
            Encoding.UTF8.GetBytes(jwtKey)),
        SecurityAlgorithms.HmacSha256);

    var token = new JwtSecurityToken(
        issuer: jwtIssuer,
        audience: jwtAudience,
        claims: claims,
        expires: DateTime.UtcNow.AddMinutes(30),
        signingCredentials: credentials);

    var tokenString =
        new JwtSecurityTokenHandler().WriteToken(token);

    return Results.Ok(new
    {
        access_token = tokenString,
        token_type = "Bearer",
        expires_in = 1800,
        username = operatorId
    });
})
.AllowAnonymous();
*/

app.MapPost("/api/auth/login",
    (LoginRequest request,
     IPasswordHasher<OperatorAccount> hasher) =>
    {
        using var connection = new SqliteConnection(cs);
        connection.Open();

        using var command = connection.CreateCommand();
        command.CommandText = """
        SELECT Id, Username, PasswordHash
        FROM Operators
        WHERE Username = $username
        """;
        command.Parameters.AddWithValue("$username", request.Username);

        using var reader = command.ExecuteReader();

        if (!reader.Read())
            return Results.Unauthorized();

        var account = new OperatorAccount
        {
            Id = reader.GetString(0),
            Username = reader.GetString(1),
            PasswordHash = reader.GetString(2)
        };

        var verification = hasher.VerifyHashedPassword(
            account,
            account.PasswordHash,
            request.Password);

        if (verification == PasswordVerificationResult.Failed)
            return Results.Unauthorized();

        // Continue with your existing JWT creation code.
        // Use account.Id and account.Username for the JWT claims.
        // Return the same token response your MVC application expects.
        var claims = new[]
{
        new Claim(
            ClaimTypes.NameIdentifier,
            account.Id),

        new Claim(
            ClaimTypes.Name,
            account.Username)
    };

        var credentials = new SigningCredentials(
            new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(jwtKey)),
            SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: jwtIssuer,
            audience: jwtAudience,
            claims: claims,
            expires: DateTime.UtcNow.AddMinutes(30),
            signingCredentials: credentials);

        var tokenString =
            new JwtSecurityTokenHandler().WriteToken(token);

        Console.WriteLine(tokenString);

        return Results.Ok(new
        {
            access_token = tokenString,
            token_type = "Bearer",
            expires_in = 1800,
            username = account.Id
        });
    })
.AllowAnonymous();

/*
app.MapGet("/api/devices/check", (string host) =>
{
    var process = new Process();

    process.StartInfo.FileName = "cmd.exe";

    process.StartInfo.Arguments =
        "/c ping " + host;

    process.StartInfo.RedirectStandardOutput = true;
    process.StartInfo.RedirectStandardError = true;
    process.StartInfo.UseShellExecute = false;
    process.StartInfo.CreateNoWindow = true;

    process.Start();

    var output = process.StandardOutput.ReadToEnd();
    var error = process.StandardError.ReadToEnd();

    process.WaitForExit();

    return Results.Ok(new
    {
        host,
        output,
        error
    });
});
*/

app.MapGet("/api/devices/check", async (string host) =>
{
    if (string.IsNullOrWhiteSpace(host))
        return Results.BadRequest("Host is required.");

    host = host.Trim();

    // Accept an IP address or a simple hostname.
    bool validHost =
        IPAddress.TryParse(host, out _) ||
        Regex.IsMatch(
            host,
            @"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(?:\.(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?))*$");

    if (!validHost)
        return Results.BadRequest("Invalid hostname or IP address.");

    var startInfo = new ProcessStartInfo
    {
        FileName = "ping.exe",
        UseShellExecute = false,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        CreateNoWindow = true
    };

    startInfo.ArgumentList.Add("-n");
    startInfo.ArgumentList.Add("2");
    startInfo.ArgumentList.Add("-w");
    startInfo.ArgumentList.Add("1000");
    startInfo.ArgumentList.Add(host);

    using var process = new Process
    {
        StartInfo = startInfo
    };

    process.Start();

    using var cts = new CancellationTokenSource(
        TimeSpan.FromSeconds(5));

    try
    {
        var outputTask = process.StandardOutput.ReadToEndAsync(
            cts.Token);

        var errorTask = process.StandardError.ReadToEndAsync(
            cts.Token);

        await process.WaitForExitAsync(cts.Token);

        var output = await outputTask;
        var error = await errorTask;

        return Results.Ok(new
        {
            host,
            exitCode = process.ExitCode,
            output,
            error
        });
    }
    catch (OperationCanceledException)
    {
        process.Kill(entireProcessTree: true);

        return Results.Problem(
            "The connectivity check timed out.",
            statusCode: 504);
    }
}).RequireAuthorization();

app.MapGet("/internal/depot-status", () =>
{
    return Results.Ok(new
    {
        service = "Depot Internal Service",
        status = "Operational",
        message = "This is a simulated internal resource."
    });
});

/*
app.MapGet("/api/external/check", async (string url) =>
{
    using var client = new HttpClient();

    try
    {
        var response = await client.GetAsync(url);

        var content = await response.Content.ReadAsStringAsync();

        return Results.Ok(new
        {
            requestedUrl = url,
            statusCode = (int)response.StatusCode,
            content
        });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(ex.Message);
    }
});
*/

var allowedHosts = builder.Configuration
    .GetSection("ExternalServices:AllowedHosts")
    .Get<string[]>()?
    .ToHashSet(StringComparer.OrdinalIgnoreCase)
    ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);

app.MapGet("/api/external/check", async (string url) =>
{
    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        return Results.BadRequest("Invalid URL.");

    if (uri.Scheme != Uri.UriSchemeHttps ||
        !uri.IsDefaultPort ||
        !string.IsNullOrEmpty(uri.UserInfo) ||
        !string.IsNullOrEmpty(uri.Fragment))
    {
        return Results.BadRequest("URL is not permitted.");
    }

    var host = uri.IdnHost.TrimEnd('.');

    if (!allowedHosts.Contains(host))
        return Results.BadRequest("Destination is not approved.");

    try
    {
        using var client = SafeHttpClientFactory.Create(allowedHosts);

        using var response = await client.GetAsync(
            uri,
            HttpCompletionOption.ResponseHeadersRead);

        // Limit the response size to 64 KB.
        await response.Content.LoadIntoBufferAsync(64 * 1024);

        var content = await response.Content.ReadAsStringAsync();

        return Results.Ok(new
        {
            requestedHost = host,
            statusCode = (int)response.StatusCode,
            content
        });
    }
    catch (HttpRequestException)
    {
        return Results.BadRequest(
            "The external service request was rejected or failed.");
    }
    catch (TaskCanceledException)
    {
        return Results.StatusCode(504);
    }
});
// .RequireAuthorization();

/*
app.MapPost("/api/config/import", (JsonElement payload) =>
{
    var options = new JsonSerializerOptions
    {
        PropertyNameCaseInsensitive = true
    };

    // Deliberately unsafe training design:
    // The client supplies a type discriminator.
    var type = payload.GetProperty("type").GetString();

    object? result = type switch
    {
        "transport" =>
            System.Text.Json.JsonSerializer.Deserialize<TransportConfiguration>(
                payload.GetProperty("data").GetRawText(),
                options),

        "command" =>
            System.Text.Json.JsonSerializer.Deserialize<DepotCommand>(
                payload.GetProperty("data").GetRawText(),
                options),

        _ => null
    };

    if (result == null)
        return Results.BadRequest("Unsupported type.");

    return Results.Ok(result);
});
*/

app.MapPost(
    "/api/config/import",
    (TransportImportDto request) =>
    {
        // Validate license plate
        if (string.IsNullOrWhiteSpace(request.Plate) ||
            !Regex.IsMatch(
                request.Plate,
                @"^[A-Z]{2}[0-9]{3}[A-Z]{2}$"))
        {
            return Results.BadRequest("Invalid license plate.");
        }

        // Validate product
        var allowedProducts = new[]
        {
        "Gasolio",
        "Benzina"
    };

        if (!allowedProducts.Contains(request.Product))
        {
            return Results.BadRequest("Invalid product.");
        }

        // Validate destination tank
        if (request.DestinationTank < 1 ||
            request.DestinationTank > 20)
        {
            return Results.BadRequest("Invalid destination tank.");
        }

        // Business operation simulation
        return Results.Ok(new
        {
            message = "Transport configuration accepted.",
            request.Plate,
            request.Product,
            request.DestinationTank
        });
    });
// .RequireAuthorization();

app.MapGet("/api/training/error", () =>
{
    throw new Exception(
        "Training exception: simulated database connection failure.");
});

/*
app.MapGet("/api/visits/{id:int}/full", (int id) =>
{
    using var c = new SqliteConnection(cs);
    c.Open();

    using var q = c.CreateCommand();

    q.CommandText = """
        SELECT *
        FROM Visits
        WHERE Id = $id
        """;

    q.Parameters.AddWithValue("$id", id);

    using var r = q.ExecuteReader();

    if (!r.Read())
        return Results.NotFound();

    var columns = new Dictionary<string, object?>();

    for (int i = 0; i < r.FieldCount; i++)
    {
        columns[r.GetName(i)] =
            r.IsDBNull(i) ? null : r.GetValue(i);
    }

    return Results.Ok(columns);
});
*/


app.MapGet("/api/visits/{id:int}/full",
    (int id, ClaimsPrincipal user) =>
    {
        var operatorId = user.FindFirstValue(ClaimTypes.NameIdentifier);

        if (string.IsNullOrWhiteSpace(operatorId))
            return Results.Unauthorized();

        using var c = new SqliteConnection(cs);
        c.Open();

        using var q = c.CreateCommand();
        q.CommandText = """
        SELECT Id, Plate, Product, Status, AssignedOperator
        FROM Visits
        WHERE Id = $id
        """;
        q.Parameters.AddWithValue("$id", id);

        using var r = q.ExecuteReader();

        if (!r.Read())
            return Results.NotFound();

        var assignedOperator = r.IsDBNull(4)
            ? null
            : r.GetString(4);

        if (!string.Equals(
                assignedOperator,
                operatorId,
                StringComparison.Ordinal))
            return Results.Forbid();

        var visit = new VisitSummaryDto(
            r.GetInt32(0),
            r.GetString(1),
            r.GetString(2),
            r.GetString(3)
        );

        return Results.Ok(visit);
    });
// .RequireAuthorization();

/*
app.Use(async (context, next) =>
{
    var authorization =
        context.Request.Headers.Authorization.ToString();

    Console.WriteLine(
        $"Authorization header: {authorization}");

    await next();
});
*/

app.Use(async (context, next) =>
{
    app.Logger.LogInformation(
        "HTTP {Method} {Path}",
        context.Request.Method,
        context.Request.Path);

    await next();
});


// Resolve the registered hasher.
var hasher = app.Services
    .GetRequiredService<IPasswordHasher<OperatorAccount>>();

var password1 = app.Configuration["TrainingUsers:Operator1Password"]
    ?? throw new InvalidOperationException(
        "Missing Operator1 training password.");

var password2 = app.Configuration["TrainingUsers:Operator2Password"]
    ?? throw new InvalidOperationException(
        "Missing Operator2 training password.");

using (var connection = new SqliteConnection(cs))
{
    connection.Open();

    using (var command = connection.CreateCommand())
    {
        command.CommandText = """
            CREATE TABLE IF NOT EXISTS Operators (
                Id TEXT PRIMARY KEY,
                Username TEXT NOT NULL UNIQUE,
                PasswordHash TEXT NOT NULL
            );
            """;

        command.ExecuteNonQuery();
    }

    SeedOperator(connection, hasher, "operator1", password1);
    SeedOperator(connection, hasher, "operator2", password2);
}

static void SeedOperator(
    SqliteConnection connection,
    IPasswordHasher<OperatorAccount> hasher,
    string username,
    string password)
{
    using var check = connection.CreateCommand();
    check.CommandText =
        "SELECT Id, PasswordHash FROM Operators WHERE Username = $username";
    check.Parameters.AddWithValue("$username", username);

    using var reader = check.ExecuteReader();

    if (reader.Read())
        return;

    reader.Close();

    var account = new OperatorAccount
    {
        Id = username,
        Username = username
    };

    account.PasswordHash = hasher.HashPassword(account, password);

    using var insert = connection.CreateCommand();
    insert.CommandText = """
        INSERT INTO Operators (Id, Username, PasswordHash)
        VALUES ($id, $username, $hash)
        """;
    insert.Parameters.AddWithValue("$id", account.Id);
    insert.Parameters.AddWithValue("$username", account.Username);
    insert.Parameters.AddWithValue("$hash", account.PasswordHash);
    insert.ExecuteNonQuery();
}

app.Run();

public sealed record DriverUpdate(string? Driver);

public record LoginRequest(
    string Username,
    string Password);


public class TransportConfiguration
{
    public string Plate { get; set; } = "";

    public string Product { get; set; } = "";
}

public class DepotCommand
{
    public string Command { get; set; } = "";
}