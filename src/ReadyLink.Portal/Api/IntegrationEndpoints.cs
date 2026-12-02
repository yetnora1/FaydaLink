using ReadyLink.Portal.Security;
using ReadyLink.Portal.Services;

namespace ReadyLink.Portal.Api;

/// <summary>The administrators' Integration console: real Fayda environments and the client IDs Fayda issues.</summary>
public static class IntegrationEndpoints
{
    public static void MapIntegration(this WebApplication app)
    {
        var admin = app.MapGroup("/api/admin/integration").RequireAuthorization(Policies.Admin).RequireRateLimiting("api");

        admin.MapGet("", (HttpContext ctx, IntegrationService s) => Results.Json(s.Overview(ctx.RequireActor(), SiteUrl(ctx))));

        admin.MapPut("/environments/{id}", (string id, EnvironmentInput input, HttpContext ctx, IntegrationService s) =>
        {
            s.UpdateEnvironment(ctx.RequireActor(), id, input);
            return Results.NoContent();
        });

        // Each check calls out to the internet, so it has its own, much smaller allowance.
        app.MapPost("/api/admin/integration/environments/{id}/check", async (string id, HttpContext ctx, IntegrationService s) =>
                Results.Json(await s.CheckAsync(ctx.RequireActor(), id, ctx.RequestAborted)))
            .RequireAuthorization(Policies.Admin).RequireRateLimiting("outbound");

        // ReadyLink's own client, for a real sign-in test by an administrator.
        admin.MapPost("/environments/{id}/test-client/key", (string id, HttpContext ctx, IntegrationService s) =>
        {
            s.PrepareTestClient(ctx.RequireActor(), id);
            return Results.NoContent();
        });
        admin.MapPut("/environments/{id}/test-client", (string id, TestClientInput input, HttpContext ctx, IntegrationService s) =>
        {
            s.SetTestClientId(ctx.RequireActor(), id, input);
            return Results.NoContent();
        });
        app.MapPost("/api/admin/integration/environments/{id}/test-signin", async (string id, HttpContext ctx, IntegrationService s) =>
                Results.Json(new { url = await s.BeginTestSignInAsync(ctx.RequireActor(), id, SiteUrl(ctx), ctx.RequestAborted) }))
            .RequireAuthorization(Policies.Admin).RequireRateLimiting("outbound");

        // Fayda sends the administrator's browser back here. It's a cross-site return, so it can't rely on the session
        // cookie; the single-use state from the start of the test is what ties it to that administrator.
        app.MapGet($"{IntegrationService.CallbackPath}/{{id}}", async (string id, HttpContext ctx, IntegrationService s) =>
        {
            var query = ctx.Request.Query.ToDictionary(q => q.Key, q => (string?)q.Value.ToString());
            try
            {
                var test = await s.CompleteTestSignInAsync(id, query, ctx.RequestAborted);
                return Results.Redirect($"/#/admin/integration?signin={(test.Ok ? "passed" : "failed")}");
            }
            catch (PortalException)
            {
                return Results.Redirect("/#/admin/integration?signin=expired");
            }
        }).RequireRateLimiting("outbound");

        admin.MapPut("/credentials/{requestId}/{environmentId}", (string requestId, string environmentId, CredentialInput input, HttpContext ctx, IntegrationService s) =>
        {
            s.SetCredential(ctx.RequireActor(), requestId, environmentId, input);
            return Results.NoContent();
        });

        admin.MapDelete("/credentials/{requestId}/{environmentId}", (string requestId, string environmentId, HttpContext ctx, IntegrationService s) =>
        {
            s.RemoveCredential(ctx.RequireActor(), requestId, environmentId);
            return Results.NoContent();
        });
    }

    /// <summary>The site's public address, as the browser sees it (proxy headers are honoured).</summary>
    private static string SiteUrl(HttpContext ctx) => $"{ctx.Request.Scheme}://{ctx.Request.Host}{ctx.Request.PathBase}";
}
