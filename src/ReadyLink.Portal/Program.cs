using System.Text.Json.Serialization;
using Microsoft.AspNetCore.HttpOverrides;
using ReadyLink.Portal.Api;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;
using ReadyLink.Portal.Services;
using ReadyLink.Portal.Simulator;

var builder = WebApplication.CreateBuilder(args);

builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
    o.SerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.Never;
});

// "Storage:Path" = a folder for data, uploads and keys, or "memory" to keep nothing on disk.
var storage = builder.Configuration["Storage:Path"];
var dataDir = storage == "memory" ? null
    : string.IsNullOrWhiteSpace(storage) ? Path.Combine(builder.Environment.ContentRootPath, "App_Data") : storage;

builder.AddReadyLinkSecurity(dataDir);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(_ => new Store(dataDir));
builder.Services.AddSingleton(_ => new InstitutionRegister(Path.Combine(AppContext.BaseDirectory, "nbe-register.json")));
builder.Services.AddSingleton<AuditLog>();
builder.Services.AddSingleton<AnswersService>();
builder.Services.AddSingleton<OnboardingService>();
builder.Services.AddSingleton<AuthService>();
builder.Services.AddSingleton<MetricsService>();
builder.Services.AddSingleton<SimulatorService>();
builder.Services.AddSingleton<IntegrationService>();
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
app.MapConnectorDownloads();
app.MapGet("/health", () => Results.Text("ok"));

// First run: there's no administrator, so print a one-time link (valid 24 hours) for creating one.
if (app.Services.GetRequiredService<AuthService>().EnsureFirstAdmin() is { } setupToken)
{
    app.Lifetime.ApplicationStarted.Register(() =>
    {
        var address = app.Urls.FirstOrDefault()?.Replace("://+", "://localhost").Replace("://*", "://localhost").Replace("://0.0.0.0", "://localhost")
                      ?? "https://your-site";
        app.Logger.LogWarning(
            "\n\n  No administrator yet. To create the first one, open this one-time link within 24 hours:\n\n    {Link}\n\n" +
            "  It works once. If it expires, restart ReadyLink for a new one.\n", $"{address.TrimEnd('/')}/#/invite/{setupToken}");
    });
}

app.Run();

public partial class Program;
