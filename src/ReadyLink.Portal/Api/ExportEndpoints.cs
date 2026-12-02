using ReadyLink.Portal.Security;
using ReadyLink.Portal.Services;

namespace ReadyLink.Portal.Api;

/// <summary>
/// Read-only exports. An administrator's session works (for download links in the console); other systems send
/// "Authorization: Bearer rlx_…" with an export token. Nothing here changes data.
/// </summary>
public static class ExportEndpoints
{
    public static void MapExports(this WebApplication app)
    {
        var export = app.MapGroup("/api/export").RequireRateLimiting("api").AddEndpointFilter(async (ctx, next) =>
        {
            var http = ctx.HttpContext;
            if (http.User.Actor() is { IsAdmin: true }) return await next(ctx);
            var header = http.Request.Headers.Authorization.ToString();
            var token = header.StartsWith("Bearer ", StringComparison.Ordinal) ? header[7..].Trim() : null;
            if (http.RequestServices.GetRequiredService<ExportService>().Authenticate(token) is not null) return await next(ctx);
            return Results.Json(new { message = "Use an administrator session or an export token.", code = "auth" }, statusCode: 401);
        });

        export.MapGet("/requests", (ExportService s) => Results.Json(s.Records()));
        export.MapGet("/measures.csv", (ExportService s) =>
            Results.File(System.Text.Encoding.UTF8.GetPreamble().Concat(System.Text.Encoding.UTF8.GetBytes(s.MeasuresCsv())).ToArray(),
                "text/csv; charset=utf-8", $"readylink-measures-{DateTime.UtcNow:yyyy-MM-dd}.csv"));
        export.MapGet("/events", (DateTimeOffset? since, ExportService s) => Results.Json(s.Events(since)));

        var admin = app.MapGroup("/api/admin/export-tokens").RequireAuthorization(Policies.Admin).RequireRateLimiting("api");
        admin.MapGet("", (HttpContext ctx, ExportService s) => Results.Json(s.Tokens(ctx.RequireActor())));
        admin.MapPost("", (ExportTokenInput input, HttpContext ctx, ExportService s) => Results.Json(new { token = s.CreateToken(ctx.RequireActor(), input) }));
        admin.MapDelete("/{id}", (string id, HttpContext ctx, ExportService s) =>
        {
            s.RevokeToken(ctx.RequireActor(), id);
            return Results.NoContent();
        });
    }
}
