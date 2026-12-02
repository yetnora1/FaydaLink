using System.Text.Json.Serialization;
using Microsoft.AspNetCore.HttpOverrides;
using ReadyLink.Portal.Api;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;
using ReadyLink.Portal.Services;
using ReadyLink.Portal.Simulator;

var builder = WebApplication.CreateBuilder(args);

// Hosts such as Render say which port to listen on. An explicit --urls or ASPNETCORE_URLS still wins.
if (string.IsNullOrEmpty(builder.Configuration["urls"]) && int.TryParse(Environment.GetEnvironmentVariable("PORT"), out var port))
    builder.WebHost.UseUrls($"http://+:{port}");

builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
    o.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.Never;
});

// Where data lives: "Storage:Postgres" (or DATABASE_URL) for a PostgreSQL database, otherwise "Storage:Path",
// a folder for data, uploads and keys, or "memory" to keep nothing.
var storage = builder.Configuration["Storage:Path"];
var postgres = builder.Configuration["Storage:Postgres"] is { Length: > 0 } pg ? pg : Environment.GetEnvironmentVariable("DATABASE_URL");
var dataDir = storage == "memory" ? null
    : string.IsNullOrWhiteSpace(storage) ? Path.Combine(builder.Environment.ContentRootPath, "App_Data") : storage;
IStorageBackend backend = !string.IsNullOrWhiteSpace(postgres) && storage != "memory" ? new PostgresStorage(postgres)
    : dataDir is null ? new MemoryStorage() : new FileStorage(dataDir);

builder.AddReadyLinkSecurity(backend, dataDir);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(backend);
builder.Services.AddSingleton(_ => new Store(backend));
builder.Services.AddSingleton(_ => new InstitutionRegister(Path.Combine(AppContext.BaseDirectory, "nbe-register.json")));
builder.Services.AddSingleton<AuditLog>();
builder.Services.AddSingleton<AnswersService>();
builder.Services.AddSingleton<OnboardingService>();
builder.Services.AddSingleton<AuthService>();
builder.Services.AddSingleton<MetricsService>();
builder.Services.AddSingleton<SimulatorService>();
builder.Services.AddSingleton<IntegrationService>();
builder.Services.AddSingleton<ExportService>();
// Reading a real Fayda environment's published settings. Private and local addresses are refused unless explicitly allowed.
builder.Services.AddSafeOutboundHttp(builder.Configuration.GetValue("Integration:AllowPrivateHosts", false));
builder.Services.Configure<ForwardedHeadersOptions>(o =>
{
    o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost;
    o.KnownNetworks.Clear();
    o.KnownProxies.Clear();
});

var app = builder.Build();

app.UseForwardedHeaders();
app.UseSecurityHeaders();
app.UseFriendlyErrors();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseRateLimiter();
app.UseCsrfProtection();
app.UseAuthorization();

app.MapApi();
app.MapAuth();
app.MapSimulator();
app.MapIntegration();
app.MapExports();
app.MapConnectorDownloads();
app.MapGet("/health", () => Results.Text("ok"));
app.Logger.LogInformation("Data is kept in {Storage}.", backend.Describe);

// An administrator from the deployment settings (kept in the host's secret settings, never in the code), for hosts
// whose storage resets on restart. Bad settings are logged and ignored, and the setup link below is used instead.
var bootstrap = app.Configuration.GetSection("Bootstrap");
if (bootstrap["AdminEmail"] is { Length: > 0 } adminEmail && bootstrap["AdminPassword"] is { Length: > 0 } adminPassword)
{
    try
    {
        if (app.Services.GetRequiredService<AuthService>().EnsureConfiguredAdmin(adminEmail, bootstrap["AdminName"], adminPassword, bootstrap["AdminTotpSecret"]))
            app.Logger.LogInformation("Administrator {Email} created from the deployment settings.", adminEmail);
    }
    catch (InvalidOperationException ex)
    {
        app.Logger.LogError("The administrator in the deployment settings wasn't created: {Reason}", ex.Message);
    }
}

// First run: there's no administrator, so print a one-time link (valid 24 hours) for creating one.
if (app.Services.GetRequiredService<AuthService>().EnsureFirstAdmin() is { } setupToken)
{
    app.Lifetime.ApplicationStarted.Register(() =>
    {
        var address = app.Configuration["Site:PublicUrl"] ?? Environment.GetEnvironmentVariable("RENDER_EXTERNAL_URL")
                      ?? app.Urls.FirstOrDefault()?.Replace("://+", "://localhost").Replace("://*", "://localhost").Replace("://0.0.0.0", "://localhost")
                      ?? "https://your-site";
        app.Logger.LogWarning(
            "\n\n  No administrator yet. To create the first one, open this one-time link within 24 hours:\n\n    {Link}\n\n" +
            "  It works once. If it expires, restart ReadyLink for a new one.\n", $"{address.TrimEnd('/')}/#/invite/{setupToken}");
    });
}

app.Run();

public partial class Program;
