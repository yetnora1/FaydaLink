using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.RateLimiting;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;

namespace ReadyLink.Portal.Security;

public sealed class SecurityOptions
{
    public int PasswordIterations { get; set; } = PasswordHasher.DefaultIterations;
    /// <summary>
    /// Sign-in, sign-up and password attempts allowed per minute from one address. Staff of one institution often share an
    /// office address, so this is generous; guessing one account's password is stopped by the lockout after 5 failures.
    /// </summary>
    public int SignInsPerMinute { get; set; } = 30;
    /// <summary>API calls allowed per minute for one person (or one address when signed out).</summary>
    public int ApiRequestsPerMinute { get; set; } = 600;
    /// <summary>Calls to the test sign-in service allowed per minute from one address.</summary>
    public int TestServiceRequestsPerMinute { get; set; } = 300;
    /// <summary>Live checks of a Fayda environment (each one calls out to the internet) allowed per minute for one administrator.</summary>
    public int IntegrationChecksPerMinute { get; set; } = 6;
    /// <summary>Redirect to https, send HSTS and mark cookies Secure. On by default; Development turns it off for localhost.</summary>
    public bool RequireHttps { get; set; } = true;
    /// <summary>Onboarding reviewers and administrators must use two-step sign-in (authenticator app codes).</summary>
    public bool RequireTwoFactorForTeam { get; set; } = true;
}

public static class Policies
{
    public const string Institution = "institution";
    public const string Team = "team";
    public const string Admin = "admin";
    public const string SignedIn = "signed-in";
}

public static class SecuritySetup
{
    public const string CsrfHeader = "X-CSRF-Token";

    public static void AddReadyLinkSecurity(this WebApplicationBuilder builder, IStorageBackend backend, string? dataDir)
    {
        var options = builder.Configuration.GetSection("Security").Get<SecurityOptions>() ?? new SecurityOptions();
        builder.Services.AddSingleton(options);
        builder.Services.AddSingleton(new PasswordHasher(options.PasswordIterations));
        builder.Services.AddHttpContextAccessor();

        // Keys that encrypt documents at rest, the test service's signing key and the cookies.
        // They live with the data: in the database when there is one, otherwise next to the data folder.
        var dp = builder.Services.AddDataProtection().SetApplicationName("ReadyLink");
        if (backend is PostgresStorage db)
        {
            builder.Services.Configure<Microsoft.AspNetCore.DataProtection.KeyManagement.KeyManagementOptions>(o => o.XmlRepository = db);
        }
        else if (dataDir is not null)
        {
            dp.PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(dataDir, "keys")));
            if (OperatingSystem.IsWindows()) dp.ProtectKeysWithDpapi();
        }

        builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o =>
        {
            o.Cookie.Name = "ReadyLink.Session";
            o.Cookie.HttpOnly = true;
            o.Cookie.SameSite = SameSiteMode.Strict;
            o.Cookie.SecurePolicy = options.RequireHttps ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
            o.ExpireTimeSpan = TimeSpan.FromHours(8);
            o.SlidingExpiration = true;
            o.Events.OnRedirectToLogin = ctx => Json(ctx.Response, 401, "Please sign in.", "auth");
            o.Events.OnRedirectToAccessDenied = ctx => Json(ctx.Response, 403, "You don't have access to this.", "forbidden");
            o.Events.OnValidatePrincipal = async ctx =>
            {
                var auth = ctx.HttpContext.RequestServices.GetRequiredService<AuthService>();
                if (ctx.Principal is null || !auth.IsSessionValid(ctx.Principal))
                {
                    ctx.RejectPrincipal();
                    await ctx.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
                }
            };
        });

        builder.Services.AddAuthorization(o =>
        {
            o.AddPolicy(Policies.SignedIn, p => p.RequireAuthenticatedUser());
            o.AddPolicy(Policies.Institution, p => p.RequireRole(Roles.Institution));
            o.AddPolicy(Policies.Team, p => p.RequireRole(Roles.Reviewer, Roles.Admin));
            o.AddPolicy(Policies.Admin, p => p.RequireRole(Roles.Admin));
        });

        builder.Services.AddAntiforgery(o =>
        {
            o.HeaderName = CsrfHeader;
            o.Cookie.Name = "ReadyLink.Csrf";
            o.Cookie.HttpOnly = true;
            o.Cookie.SameSite = SameSiteMode.Strict;
            o.Cookie.SecurePolicy = options.RequireHttps ? CookieSecurePolicy.Always : CookieSecurePolicy.SameAsRequest;
        });

        builder.Services.AddRateLimiter(o =>
        {
            o.RejectionStatusCode = 429;
            o.OnRejected = (ctx, ct) => new ValueTask(Json(ctx.HttpContext.Response, 429, "Too many attempts. Please wait a minute and try again.", "rate"));
            static string Ip(HttpContext h) => h.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            o.AddPolicy("auth", h => RateLimitPartition.GetFixedWindowLimiter("auth:" + Ip(h),
                _ => new FixedWindowRateLimiterOptions { PermitLimit = options.SignInsPerMinute, Window = TimeSpan.FromMinutes(1) }));
            o.AddPolicy("api", h => RateLimitPartition.GetFixedWindowLimiter("api:" + (h.User.Actor()?.Id ?? Ip(h)),
                _ => new FixedWindowRateLimiterOptions { PermitLimit = options.ApiRequestsPerMinute, Window = TimeSpan.FromMinutes(1) }));
            o.AddPolicy("sim", h => RateLimitPartition.GetFixedWindowLimiter("sim:" + Ip(h),
                _ => new FixedWindowRateLimiterOptions { PermitLimit = options.TestServiceRequestsPerMinute, Window = TimeSpan.FromMinutes(1) }));
            o.AddPolicy("outbound", h => RateLimitPartition.GetFixedWindowLimiter("outbound:" + (h.User.Actor()?.Id ?? Ip(h)),
                _ => new FixedWindowRateLimiterOptions { PermitLimit = options.IntegrationChecksPerMinute, Window = TimeSpan.FromMinutes(1) }));
        });

        builder.WebHost.ConfigureKestrel(k => k.Limits.MaxRequestBodySize = 12 * 1024 * 1024);
        if (options.RequireHttps) builder.Services.AddHsts(h => { h.MaxAge = TimeSpan.FromDays(365); h.IncludeSubDomains = true; });
    }

    /// <summary>Security headers on every response. The test sign-in pages redirect to institutions' apps, so form-action is wider there.</summary>
    public static void UseSecurityHeaders(this WebApplication app)
    {
        var options = app.Services.GetRequiredService<SecurityOptions>();
        if (options.RequireHttps)
        {
            app.UseHsts();
            app.UseHttpsRedirection();
        }
        app.Use(async (ctx, next) =>
        {
            var h = ctx.Response.Headers;
            h.XContentTypeOptions = "nosniff";
            h["Referrer-Policy"] = "no-referrer";
            h.XFrameOptions = "DENY";
            h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=(), usb=()";
            h["Cross-Origin-Opener-Policy"] = "same-origin";
            var formAction = ctx.Request.Path.StartsWithSegments("/sim") ? "'self' http: https:" : "'self'";
            h.ContentSecurityPolicy =
                "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; font-src 'self'; connect-src 'self'; " +
                $"frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action {formAction}";
            if (ctx.Request.Path.StartsWithSegments("/api")) h.CacheControl = "no-store";
            await next();
        });
    }

    /// <summary>
    /// Every API call that changes something must carry the anti-forgery token from /api/auth/csrf in the X-CSRF-Token header.
    /// Together with SameSite=Strict cookies this stops other sites from acting on a signed-in person's behalf.
    /// </summary>
    public static void UseCsrfProtection(this WebApplication app) => app.Use(async (ctx, next) =>
    {
        if (ctx.Request.Path.StartsWithSegments("/api") && !HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method)
            && !HttpMethods.IsOptions(ctx.Request.Method))
        {
            var antiforgery = ctx.RequestServices.GetRequiredService<IAntiforgery>();
            if (!await antiforgery.IsRequestValidAsync(ctx))
            {
                await Json(ctx.Response, 400, "Your session needs refreshing. Please try again.", "csrf");
                return;
            }
        }
        await next();
    });

    public static Task Json(HttpResponse response, int status, string message, string code)
    {
        response.StatusCode = status;
        response.ContentType = "application/json; charset=utf-8";
        return response.WriteAsJsonAsync(new { message, code });
    }
}
