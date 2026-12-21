using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;
using PetroDepot.Web.Models;
using System.Diagnostics;
using System.Net.Http.Json;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace PetroDepot.Web.Controllers;
public class HomeController : Controller
{
    private static string _boardMessage = "Nessuna nuova comunicazione.";
    private readonly IHttpClientFactory _http;

    private readonly IWebHostEnvironment _environment;

    public HomeController(
        IHttpClientFactory httpClientFactory,
        IWebHostEnvironment environment)
    {
        _http = httpClientFactory;
        _environment = environment;
    }

    private HttpClient Api => _http.CreateClient("PetroDepotApi");

    // The MVC application gets visit data from the Web API. It does not access SQLite directly.
    public async Task<IActionResult> Index()
    {
        var visits = await Api.GetFromJsonAsync<List<Visit>>("/api/visits") ?? new List<Visit>();
        return View(visits);
    }

    // The SQL Injection is now in the API. This MVC action forwards untrusted input to it.
    [HttpGet]
    public async Task<IActionResult> Search(string plate = "")
    {
        var results = await Api.GetFromJsonAsync<List<Visit>>(
            $"/api/visits/search?plate={Uri.EscapeDataString(plate)}") ?? new List<Visit>();
        ViewBag.SearchTerm = plate;
        return View(results);
    }

    // LAB XSS: deliberately bypass Razor's automatic HTML encoding.
    public IActionResult ArrivalMessage(string message = "Mezzo arrivato al varco") { ViewBag.Message = message; return View(); }

    // LAB Stored XSS: user-controlled content is retained and rendered without encoding.
    [HttpPost]
    public IActionResult SaveBoardMessage(string message) { _boardMessage = message; return RedirectToAction(nameof(Board)); }

    [Authorize]
    public IActionResult Board() { ViewBag.Message = _boardMessage; return View(); }

    // LAB CSRF: state-changing GET; no antiforgery validation on POST.
    [HttpGet]
    public async Task<IActionResult> MarkDeparted(int id)
    {
        var response = await Api.PostAsync($"/api/visits/{id}/depart", content: null);
        response.EnsureSuccessStatusCode();
        return RedirectToAction(nameof(Index));
    }

    [HttpPost]
    public async Task<IActionResult> UpdateDriver(int id, string driver)
    {
        var response = await Api.PostAsJsonAsync($"/api/visits/{id}/driver", new { driver });
        response.EnsureSuccessStatusCode();
        return RedirectToAction(nameof(Index));
    }

    // LAB Path Traversal: filename is combined with a directory without canonical-path validation.
    public IActionResult Download(string file)
    {
        var path = Path.Combine(Directory.GetCurrentDirectory(), "wwwroot", "uploads", file);
        if (!System.IO.File.Exists(path)) return NotFound(path); // also leaks the resolved path
        return PhysicalFile(path, "application/octet-stream", Path.GetFileName(path));
    }

    // LAB Command Injection: concatenates untrusted input into a shell command.
    [HttpPost]
    public async Task<IActionResult> PingCamera(string host)
    {
        var isWindows = OperatingSystem.IsWindows();
        var psi = new ProcessStartInfo(isWindows ? "cmd.exe" : "/bin/sh")
        {
            Arguments = isWindows ? "/c echo Camera check: " + host : "-c \"echo Camera check: " + host + "\"",
            RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false
        };
        using var process = Process.Start(psi)!;
        var output = await process.StandardOutput.ReadToEndAsync();
        await process.WaitForExitAsync();
        return Content(output);
    }

    // LAB SSRF: accepts an arbitrary URL, including internal network destinations.
    public async Task<IActionResult> CameraSnapshot(string url)
    {
        var response = await _http.CreateClient().GetAsync(url);
        return Content(await response.Content.ReadAsStringAsync(), "text/plain");
    }

    // LAB insecure deserialization: Newtonsoft TypeNameHandling.All trusts incoming type metadata.
    [HttpPost]
    public IActionResult ImportTelemetry([FromBody] string json)
    {
        var data = JsonConvert.DeserializeObject<object>(json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });
        return Content(data?.ToString() ?? "No telemetry");
    }

    [Authorize]
    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult MarkDeparture(int visitId)
    {
        if (!Request.Cookies.ContainsKey("depot_session"))
            return Unauthorized();

        TempData["Message"] =
            $"Il mezzo {visitId} è stato registrato come uscito.";

        return RedirectToAction(nameof(Board));
    }

    [HttpGet]
    public IActionResult DemoLogin()
    {
        Response.Cookies.Append(
            "depot_session",
            "operator-demo",
            new CookieOptions
            {
                HttpOnly = true,
                SameSite = SameSiteMode.Lax,
                Secure = false, // HTTP localhost lab only
                Path = "/"
            });

        return Content("Demo operator session established.");
    }


    [AllowAnonymous]
    [HttpGet]
    public IActionResult Login()
    {
        return View();
    }

    [AllowAnonymous]
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Login(
        string username,
        string password)
    {
        // var client = _httpClientFactory.CreateClient("PetroDepotApi");

        var client = Api;

        // private HttpClient Api => _http.CreateClient("PetroDepotApi");

    var response = await client.PostAsJsonAsync(
            "/api/auth/login",
            new { Username = username, Password = password });

        if (!response.IsSuccessStatusCode)
        {
            ViewBag.Error = "Credenziali non valide.";
            return View();
        }

        var result = await response.Content.ReadFromJsonAsync<LoginResponse>();

        if (result == null ||
            string.IsNullOrWhiteSpace(result.AccessToken))
        {
            ViewBag.Error = "Risposta di autenticazione non valida.";
            return View();
        }

        var claims = new List<Claim>
    {
        new Claim(ClaimTypes.Name, username),
        new Claim("access_token", result.AccessToken)
    };

        var identity = new ClaimsIdentity(
            claims,
            CookieAuthenticationDefaults.AuthenticationScheme);

        var principal = new ClaimsPrincipal(identity);

        await HttpContext.SignInAsync(
            CookieAuthenticationDefaults.AuthenticationScheme,
            principal);

        return RedirectToAction(nameof(Board));
    }

    [Authorize]
    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Logout()
    {
        await HttpContext.SignOutAsync(
            CookieAuthenticationDefaults.AuthenticationScheme);

        return RedirectToAction(nameof(Login));
    }

    [Authorize]
    [HttpGet]
    public async Task<IActionResult> VisitDetails(int id)
    {
        var token = User.FindFirst("access_token")?.Value;

        if (string.IsNullOrWhiteSpace(token))
            return Challenge();


        // var client = _httpClientFactory.CreateClient("PetroDepotApi");

        var client = Api;
        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue(
                "Bearer", token);

        var response = await client.GetAsync(
            $"/api/visits/{id}");

        if (response.StatusCode == System.Net.HttpStatusCode.Forbidden)
            return Forbid();

        if (response.StatusCode == System.Net.HttpStatusCode.NotFound)
            return NotFound();

        if (!response.IsSuccessStatusCode)
            return StatusCode((int)response.StatusCode);

        var visit = await response.Content.ReadFromJsonAsync<object>();

        return Json(visit);
    }

    [Authorize]
    [HttpGet]
    public IActionResult AccessDenied()
    {
        return View();
    }

    /*
    [Authorize]
    [HttpGet]
    public IActionResult DownloadDocument(string filename)
    {
        var documentsPath = Path.Combine(
            Directory.GetCurrentDirectory(),
            "Documents");

        var filePath = Path.Combine(
            documentsPath,
            filename);

        if (!System.IO.File.Exists(filePath))
            return NotFound();

        var fileBytes = System.IO.File.ReadAllBytes(filePath);

        return File(
            fileBytes,
            "application/octet-stream",
            Path.GetFileName(filePath));
    }
    */

    [Authorize]
    [HttpGet]
    public IActionResult DownloadDocument(string filename)
    {
        if (string.IsNullOrWhiteSpace(filename))
            return BadRequest("Invalid filename.");

        // Allow only simple document filenames.
        if (!Regex.IsMatch(
            filename,
            @"^[A-Za-z0-9_-]+\.(pdf|txt)$",
            RegexOptions.IgnoreCase))
        {
            return BadRequest("Invalid filename.");
        }

        var documentsPath = Path.GetFullPath(
            Path.Combine(
                _environment.ContentRootPath,
                "Documents"));

        var filePath = Path.GetFullPath(
            Path.Combine(documentsPath, filename));

        var comparison = OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase
            : StringComparison.Ordinal;

        var allowedPrefix = documentsPath +
            Path.DirectorySeparatorChar;

        if (!filePath.StartsWith(allowedPrefix, comparison))
            return BadRequest("Access to this path is not permitted.");

        Console.WriteLine("filePath: " + filePath);

        
        if (!System.IO.File.Exists(filePath))
            return NotFound();

        /*
        return File(
            filePath,
            "application/octet-stream",
            filename);
        */

        return PhysicalFile(
    filePath,
    "application/octet-stream");
    }

}

public class LoginResponse
{
    [JsonPropertyName("access_token")]
    public string AccessToken { get; set; } = "";

    [JsonPropertyName("token_type")]
    public string TokenType { get; set; } = "";

    [JsonPropertyName("expires_in")]
    public int ExpiresIn { get; set; }

    [JsonPropertyName("username")]
    public string Username { get; set; } = "";
}

