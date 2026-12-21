using Microsoft.AspNetCore.Authentication.Cookies;
using PetroDepot.Web.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddHttpContextAccessor();

builder.Services.AddTransient<JwtAuthorizationHandler>();

builder.Services.AddControllersWithViews();

// Server-to-server HTTP client used by MVC controllers to call PetroDepot.Api.
/*
builder.Services.AddHttpClient("PetroDepotApi", client =>
{
    var baseUrl = builder.Configuration["ApiSettings:BaseUrl"] ?? "http://localhost:5081";
    client.BaseAddress = new Uri(baseUrl);
});
*/

builder.Services.AddHttpClient(
    "PetroDepotApi",
    client =>
    {
        client.BaseAddress =
            new Uri("http://localhost:5081");
    })
    .AddHttpMessageHandler<JwtAuthorizationHandler>();

// INTENTIONALLY INSECURE: permissive antiforgery cookie setting for Module 2 labs.
// builder.Services.AddAntiforgery(o => o.Cookie.SameSite = SameSiteMode.None);

builder.Services.AddAntiforgery(options =>
{
    options.Cookie.Name = "PetroDepot.Antiforgery";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.Cookie.SecurePolicy = CookieSecurePolicy.None;
});

builder.Services
    .AddAuthentication(
        CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.LoginPath = "/Home/Login";
        options.LogoutPath = "/Home/Logout";
        options.AccessDeniedPath = "/Home/AccessDenied";

        options.Cookie.HttpOnly = true;
        options.Cookie.SameSite = SameSiteMode.Lax;
        options.Cookie.SecurePolicy =
            CookieSecurePolicy.None;
    });

builder.Services.AddAuthorization();

var app = builder.Build();

app.UseAuthentication();
// app.UseAuthorization();

app.UseDeveloperExceptionPage(); // Lab: Security Misconfiguration / information disclosure
app.UseStaticFiles();
app.UseRouting();
app.UseAuthorization();
app.MapControllerRoute(name: "default", pattern: "{controller=Home}/{action=Index}/{id?}");

// The Web project owns the simulated document files, but not the database.
var upload = Path.Combine(app.Environment.ContentRootPath, "wwwroot", "uploads");
Directory.CreateDirectory(upload);
var waybill = Path.Combine(upload, "waybill-1.txt");
var certificate = Path.Combine(upload, "certificate-2.txt");
if (!File.Exists(waybill)) File.WriteAllText(waybill, "TRAINING DOCUMENT - Transport document for visit 1");
if (!File.Exists(certificate)) File.WriteAllText(certificate, "TRAINING DOCUMENT - Product certificate for visit 2");

app.Run();
