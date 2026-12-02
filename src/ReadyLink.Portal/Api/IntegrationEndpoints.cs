using ReadyLink.Portal.Security;
using ReadyLink.Portal.Services;

namespace ReadyLink.Portal.Api;

/// <summary>The administrators' Integration console: real Fayda environments and the client IDs Fayda issues.</summary>
public static class IntegrationEndpoints
{
    public static void MapIntegration(this WebApplication app)
    {
        var admin = app.MapGroup("/api/admin/integration").RequireAuthorization(Policies.Admin).RequireRateLimiting("api");

        admin.MapGet("", (HttpContext ctx, IntegrationService s) => Results.Json(s.Overview(ctx.RequireActor())));

        admin.MapPut("/environments/{id}", (string id, EnvironmentInput input, HttpContext ctx, IntegrationService s) =>
        {
            s.UpdateEnvironment(ctx.RequireActor(), id, input);
            return Results.NoContent();
        });

        // Each check calls out to the internet, so it has its own, much smaller allowance.
        app.MapPost("/api/admin/integration/environments/{id}/check", async (string id, HttpContext ctx, IntegrationService s) =>
                Results.Json(await s.CheckAsync(ctx.RequireActor(), id, ctx.RequestAborted)))
            .RequireAuthorization(Policies.Admin).RequireRateLimiting("outbound");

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
}
