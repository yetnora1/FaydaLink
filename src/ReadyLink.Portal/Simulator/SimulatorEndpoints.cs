using System.Net;
using System.Text;
using ReadyLink.Portal.Domain;

namespace ReadyLink.Portal.Simulator;

public static class SimulatorEndpoints
{
    public static string Issuer(HttpRequest req) => $"{req.Scheme}://{req.Host}{req.PathBase}/sim";

    public static void MapSimulator(this WebApplication app)
    {
        var sim = app.MapGroup("/sim");

        sim.MapGet("/.well-known/openid-configuration", (HttpContext ctx, SimulatorService s) =>
            Results.Json(s.Discovery(Issuer(ctx.Request))));

        sim.MapGet("/jwks", (SimulatorService s) => Results.Json(s.Jwks()));

        sim.MapGet("/authorize", (HttpContext ctx, SimulatorService s) =>
        {
            var q = ctx.Request.Query.ToDictionary(kv => kv.Key, kv => (string?)kv.Value.ToString());
            return s.Authorize(q) switch
            {
                ShowSignIn show => Page(SignInPage(show.Txn, null)),
                ShowError err => Page(ErrorPage(err.Title, err.Message), 400),
                RedirectTo r => Results.Redirect(r.Url),
                _ => Results.StatusCode(500),
            };
        });

        sim.MapPost("/authorize/signin", async (HttpContext ctx, SimulatorService s) =>
        {
            var form = await ctx.Request.ReadFormAsync();
            var txn = s.GetTransaction(form["txn"]);
            if (txn is null) return Page(ErrorPage("This sign-in has expired", "Sign-ins must finish within 5 minutes. Go back to the app and start again."), 400);
            var error = s.SignIn(txn, form["person"], form["method"], form["otp"], form["fail"] == "on");
            return error is null ? Page(ConsentPage(txn)) : Page(SignInPage(txn, error), 400);
        });

        sim.MapPost("/authorize/consent", async (HttpContext ctx, SimulatorService s) =>
        {
            var form = await ctx.Request.ReadFormAsync();
            var txn = s.GetTransaction(form["txn"]);
            if (txn is null) return Page(ErrorPage("This sign-in has expired", "Sign-ins must finish within 5 minutes. Go back to the app and start again."), 400);
            var url = s.Consent(txn, form["action"] == "allow", form["claims"].Where(c => c is not null).Select(c => c!));
            return Results.Redirect(url);
        });

        sim.MapPost("/token", async (HttpContext ctx, SimulatorService s) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            ctx.Response.Headers.Pragma = "no-cache";
            if (!ctx.Request.HasFormContentType)
                return Results.Json(new { error = "invalid_request", error_description = "Send the token request as application/x-www-form-urlencoded." }, statusCode: 400);
            var form = await ctx.Request.ReadFormAsync();
            var result = s.Token(form.ToDictionary(kv => kv.Key, kv => (string?)kv.Value.ToString()), Issuer(ctx.Request));
            if (result.Status == 401) ctx.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_client\"";
            return Results.Json(result.Body, statusCode: result.Status);
        });

        sim.MapMethods("/userinfo", new[] { "GET", "POST" }, (HttpContext ctx, SimulatorService s) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var r = s.Userinfo(ctx.Request.Headers.Authorization.ToString());
            if (r.Status == 401) ctx.Response.Headers.WWWAuthenticate = "Bearer error=\"invalid_token\"";
            return Results.Text(r.Body, r.ContentType, Encoding.UTF8, r.Status);
        });
    }

    private static IResult Page(string html, int status = 200) => Results.Content(html, "text/html; charset=utf-8", Encoding.UTF8, status);

    private static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

    private static string Layout(string title, string body) => $$"""
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8">
          <meta name="viewport" content="width=device-width, initial-scale=1">
          <meta name="robots" content="noindex">
          <title>{{E(title)}} | Test sign-in</title>
          <link rel="icon" href="/favicon.svg" type="image/svg+xml">
          <link rel="stylesheet" href="/css/sim.css">
        </head>
        <body>
          <div class="sim-bar">Test sign-in service: made-up people only, not connected to Fayda.</div>
          <main class="sim">
        {{body}}
          </main>
          <footer class="sim-footer">Independent prototype for KAMA FaydaVerse 02. Not affiliated with Fayda or the National ID Program.</footer>
        </body>
        </html>
        """;

    private static string SignInPage(AuthTransaction txn, string? error)
    {
        var otp = txn.Acrs.Contains("mosip:idp:acr:generated-code");
        var bio = txn.Acrs.Contains("mosip:idp:acr:biometrics");
        var sb = new StringBuilder();
        sb.Append($"<h1>Sign in to continue to {E(txn.Client.AppName)}</h1>");
        sb.Append($"<p class=\"lead\">{E(txn.Client.InstitutionName)} is asking you to sign in with your national ID. This is the test service, so choose a made-up person.</p>");
        if (error is not null) sb.Append($"<p class=\"alert\" role=\"alert\">{E(error)}</p>");
        sb.Append("<form method=\"post\" action=\"/sim/authorize/signin\" class=\"card\">");
        sb.Append($"<input type=\"hidden\" name=\"txn\" value=\"{E(txn.Id)}\">");
        sb.Append("<fieldset><legend>Test person</legend><div class=\"people\">");
        var first = true;
        foreach (var p in TestIdentities.All)
        {
            sb.Append($"<label class=\"person\"><input type=\"radio\" name=\"person\" value=\"{p.Id}\"{(first ? " checked" : "")}>");
            sb.Append($"<span class=\"avatar\" aria-hidden=\"true\">{E(p.Initials)}</span><span><strong>{E(p.Name)}</strong>");
            sb.Append($"<small>{E(p.DisplayId)}{(p.FailsSignIn ? ". Sign-in always fails, for testing errors." : "")}</small></span></label>");
            first = false;
        }
        sb.Append("</div></fieldset>");
        sb.Append("<fieldset><legend>How to sign in</legend>");
        if (otp)
        {
            sb.Append($"<label class=\"method\"><input type=\"radio\" name=\"method\" value=\"otp\"{(otp ? " checked" : "")}> One-time code by SMS</label>");
            sb.Append("<div class=\"field\"><label for=\"otp\">Code</label>");
            sb.Append($"<input id=\"otp\" name=\"otp\" inputmode=\"numeric\" autocomplete=\"one-time-code\" maxlength=\"6\" placeholder=\"{TestIdentities.TestOtp}\">");
            sb.Append($"<small>In the test service the code is always {TestIdentities.TestOtp}.</small></div>");
        }
        if (bio)
        {
            sb.Append($"<label class=\"method\"><input type=\"radio\" name=\"method\" value=\"biometrics\"{(!otp ? " checked" : "")}> Fingerprint or face</label>");
            sb.Append("<label class=\"check\"><input type=\"checkbox\" name=\"fail\"> Make the scan fail, to test a retry</label>");
        }
        sb.Append("</fieldset>");
        sb.Append("<button type=\"submit\" class=\"primary\">Continue</button></form>");
        sb.Append(CancelForm(txn));
        return Layout("Sign in", sb.ToString());
    }

    private static string ConsentPage(AuthTransaction txn)
    {
        var sb = new StringBuilder();
        sb.Append($"<h1>Share your details with {E(txn.Client.AppName)}?</h1>");
        sb.Append($"<p class=\"lead\">{E(txn.Client.InstitutionName)} will receive the details you allow below.</p>");
        sb.Append("<form method=\"post\" action=\"/sim/authorize/consent\" class=\"card\">");
        sb.Append($"<input type=\"hidden\" name=\"txn\" value=\"{E(txn.Id)}\">");
        if (txn.Claims.Count == 0) sb.Append("<p>Only a confirmation that you signed in. No personal details.</p>");
        else
        {
            sb.Append("<ul class=\"claims\">");
            foreach (var c in txn.Claims)
            {
                var info = Catalog.Claims.First(x => x.Key == c);
                var essential = txn.Essential.Contains(c);
                sb.Append("<li><label class=\"check\">");
                sb.Append(essential
                    ? $"<input type=\"checkbox\" checked disabled> {E(info.Label)} <span class=\"tag\">Required</span>"
                    : $"<input type=\"checkbox\" name=\"claims\" value=\"{E(c)}\" checked> {E(info.Label)}");
                sb.Append("</label></li>");
            }
            sb.Append("</ul>");
        }
        var how = txn.Acr == "mosip:idp:acr:biometrics" ? "fingerprint" : "a one-time code";
        sb.Append($"<p class=\"muted\">Signed in as {E(txn.Identity?.Name)} ({E(txn.Identity?.DisplayId)}) with {how}.</p>");
        sb.Append("<div class=\"actions\"><button type=\"submit\" name=\"action\" value=\"allow\" class=\"primary\">Allow</button>");
        sb.Append("<button type=\"submit\" name=\"action\" value=\"cancel\" class=\"secondary\">Cancel</button></div></form>");
        return Layout("Share your details", sb.ToString());
    }

    private static string CancelForm(AuthTransaction txn) =>
        $"<form method=\"post\" action=\"/sim/authorize/consent\" class=\"cancel\"><input type=\"hidden\" name=\"txn\" value=\"{E(txn.Id)}\">" +
        $"<button type=\"submit\" name=\"action\" value=\"cancel\" class=\"link\">Cancel and return to {E(txn.Client.AppName)}</button></form>";

    private static string ErrorPage(string title, string message) =>
        Layout(title, $"<h1>{E(title)}</h1><p class=\"lead\">{E(message)}</p><p class=\"muted\">You can close this window.</p>");
}
