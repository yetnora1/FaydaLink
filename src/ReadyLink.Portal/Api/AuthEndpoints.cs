using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;
using ReadyLink.Portal.Services;

namespace ReadyLink.Portal.Api;

public static class AuthEndpoints
{
    private const string Scheme = CookieAuthenticationDefaults.AuthenticationScheme;
    private const string TicketCookie = "ReadyLink.SignIn";
    private const string TicketPath = "/api/auth";

    public static void MapAuth(this WebApplication app)
    {
        var auth = app.MapGroup("/api/auth");

        auth.MapGet("/csrf", (HttpContext ctx, IAntiforgery af) => Results.Json(new { token = af.GetAndStoreTokens(ctx).RequestToken }));

        auth.MapGet("/me", (HttpContext ctx, AuthService s) =>
            ctx.User.Actor() is { } a ? Results.Json(s.Me(a)) : Results.Json(new { message = "Please sign in.", code = "auth" }, statusCode: 401));

        auth.MapPost("/signup", async (SignUpInput input, HttpContext ctx, AuthService s) =>
        {
            var (user, requestId) = s.SignUp(input);
            await ctx.SignInAsync(Scheme, s.Principal(s.CompleteSignIn(user.Id, "Signed in after creating the account.")));
            return Results.Json(new { requestId });
        }).RequireRateLimiting("auth");

        // Step 1: email and password. Step 2, when needed: a code from the authenticator app (or setting one up).
        auth.MapPost("/signin", async (SignInInput input, HttpContext ctx, AuthService s) =>
        {
            var outcome = s.SignIn(input);
            return await Continue(ctx, s, outcome.User, outcome.Next);
        }).RequireRateLimiting("auth");

        auth.MapPost("/2fa/verify", async (CodeInput input, HttpContext ctx, AuthService s) =>
        {
            var user = s.ReadTicket(ctx.Request.Cookies[TicketCookie]);
            if (!user.TwoFactorEnabled) throw new PortalException(409, "Set up two-step sign-in first.");
            s.VerifySecondFactor(user.Id, input.Code);
            return await Finish(ctx, s, user.Id, "Signed in with two-step sign-in.", null);
        }).RequireRateLimiting("auth");

        auth.MapPost("/2fa/setup", async (CodeInput input, HttpContext ctx, AuthService s) =>
        {
            var user = s.ReadTicket(ctx.Request.Cookies[TicketCookie]);
            var codes = s.ConfirmSetup(user.Id, input.Code);
            return await Finish(ctx, s, user.Id, "Signed in after setting up two-step sign-in.", codes);
        }).RequireRateLimiting("auth");

        auth.MapPost("/signout", async (HttpContext ctx, AuditLog audit) =>
        {
            if (ctx.User.Actor() is { } a) audit.Write(a, "account.signout", "Signed out.");
            await ctx.SignOutAsync(Scheme);
            return Results.NoContent();
        });

        auth.MapPost("/password", async (ChangePasswordInput input, HttpContext ctx, AuthService s) =>
        {
            var user = s.ChangePassword(ctx.RequireActor(), input);
            await ctx.SignInAsync(Scheme, s.Principal(user)); // keep this session; every other one has ended
            return Results.NoContent();
        }).RequireAuthorization(Policies.SignedIn).RequireRateLimiting("auth");

        auth.MapPost("/signout-everywhere", async (HttpContext ctx, AuthService s) =>
        {
            var a = ctx.RequireActor();
            s.SignOutEverywhere(a, a.Id);
            await ctx.SignOutAsync(Scheme);
            return Results.NoContent();
        }).RequireAuthorization(Policies.SignedIn);

        // Two-step sign-in from the account page.
        auth.MapPost("/2fa/enable", (HttpContext ctx, AuthService s) => Results.Json(s.BeginSetup(ctx.RequireActor().Id)))
            .RequireAuthorization(Policies.SignedIn).RequireRateLimiting("auth");
        auth.MapPost("/2fa/enable/confirm", (CodeInput input, HttpContext ctx, AuthService s) =>
            Results.Json(new { recoveryCodes = s.ConfirmSetup(ctx.RequireActor().Id, input.Code) }))
            .RequireAuthorization(Policies.SignedIn).RequireRateLimiting("auth");
        auth.MapPost("/2fa/recovery-codes", (CodeInput input, HttpContext ctx, AuthService s) =>
            Results.Json(new { recoveryCodes = s.RegenerateRecoveryCodes(ctx.RequireActor(), input.Code) }))
            .RequireAuthorization(Policies.SignedIn).RequireRateLimiting("auth");
        auth.MapPost("/2fa/disable", (DisableTwoFactorInput input, HttpContext ctx, AuthService s) =>
        {
            s.DisableTwoFactor(ctx.RequireActor(), input);
            return Results.NoContent();
        }).RequireAuthorization(Policies.SignedIn).RequireRateLimiting("auth");

        // Invite and reset links.
        // Link tokens are 256-bit random values, so looking one up is rate-limited like any other API call.
        auth.MapGet("/link/{token}", (string token, AuthService s) => Results.Json(s.DescribeToken(token))).RequireRateLimiting("api");

        auth.MapPost("/invite/accept", async (AcceptInviteInput input, HttpContext ctx, AuthService s) =>
        {
            var user = s.AcceptInvite(input);
            return await Continue(ctx, s, user, s.RequiresTwoFactor(user) ? "setup" : "done");
        }).RequireRateLimiting("auth");

        auth.MapPost("/reset", (ResetPasswordInput input, AuthService s) =>
        {
            s.ResetPassword(input);
            return Results.NoContent();
        }).RequireRateLimiting("auth");

        // People in my organisation (institution users) or everyone (administrators), and invites.
        auth.MapGet("/people", (HttpContext ctx, AuthService s) => Results.Json(s.People(ctx.RequireActor()))).RequireAuthorization(Policies.SignedIn);
        auth.MapPost("/invites", (InviteInput input, HttpContext ctx, AuthService s) => Results.Json(s.CreateInvite(ctx.RequireActor(), input)))
            .RequireAuthorization(Policies.SignedIn).RequireRateLimiting("api");
        auth.MapDelete("/invites/{id}", (string id, HttpContext ctx, AuthService s) => { s.RevokeInvite(ctx.RequireActor(), id); return Results.NoContent(); })
            .RequireAuthorization(Policies.SignedIn);

        // Administration.
        var admin = app.MapGroup("/api/admin").RequireAuthorization(Policies.Admin).RequireRateLimiting("api");
        admin.MapPost("/users/{id}/disable", (string id, HttpContext ctx, AuthService s) => { s.SetDisabled(ctx.RequireActor(), id, true); return Results.NoContent(); });
        admin.MapPost("/users/{id}/enable", (string id, HttpContext ctx, AuthService s) => { s.SetDisabled(ctx.RequireActor(), id, false); return Results.NoContent(); });
        admin.MapPost("/users/{id}/signout", (string id, HttpContext ctx, AuthService s) => { s.SignOutEverywhere(ctx.RequireActor(), id); return Results.NoContent(); });
        admin.MapPost("/users/{id}/reset-link", (string id, HttpContext ctx, AuthService s) => Results.Json(s.CreateResetLink(ctx.RequireActor(), id)));
        admin.MapPost("/users/{id}/reset-2fa", (string id, HttpContext ctx, AuthService s) => { s.ResetTwoFactor(ctx.RequireActor(), id); return Results.NoContent(); });
        admin.MapGet("/audit", (string? q, string? action, AuditLog audit) => Results.Json(audit.Query(q, action)));
    }

    /// <summary>After a correct password (or a new account from an invite): sign in now, or hand out a ticket for the code step.</summary>
    private static async Task<IResult> Continue(HttpContext ctx, AuthService s, UserAccount user, string next)
    {
        if (next == "done")
        {
            await ctx.SignInAsync(Scheme, s.Principal(user));
            return Results.Json(new { next, me = s.Me(Actor.From(user)) });
        }
        ctx.Response.Cookies.Append(TicketCookie, s.IssueTicket(user), new CookieOptions
        {
            HttpOnly = true, SameSite = SameSiteMode.Strict, Secure = ctx.Request.IsHttps, Path = TicketPath,
            MaxAge = AuthService.TicketLifetime, IsEssential = true,
        });
        return next == "setup"
            ? Results.Json(new { next, setup = s.BeginSetup(user.Id) })
            : Results.Json(new { next });
    }

    private static async Task<IResult> Finish(HttpContext ctx, AuthService s, string userId, string detail, List<string>? recoveryCodes)
    {
        ctx.Response.Cookies.Delete(TicketCookie, new CookieOptions { Path = TicketPath });
        var user = s.CompleteSignIn(userId, detail);
        await ctx.SignInAsync(Scheme, s.Principal(user));
        return Results.Json(new { next = "done", recoveryCodes, me = s.Me(Actor.From(user)) });
    }
}
