using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;
using ReadyLink.Portal.Services;
using ReadyLink.Portal.Simulator;

namespace ReadyLink.Portal.Api;

public static class ApiEndpoints
{
    public static void MapApi(this WebApplication app)
    {
        var open = app.MapGroup("/api").RequireRateLimiting("api");

        open.MapGet("/meta", (InstitutionRegister register) => Results.Json(new
        {
            baselineDays = Catalog.BaselineDays,
            stages = Catalog.Stages.Select(s => new { key = s.Key.ToString(), s.Track, s.Title, s.Summary }),
            institutionTypes = Catalog.InstitutionTypes,
            licensedTypes = Catalog.LicensedTypes,
            stacks = Catalog.Stacks,
            claims = Catalog.Claims,
            authMethods = Catalog.AuthMethods,
            documents = Catalog.Documents,
            testOtp = TestIdentities.TestOtp,
            testPeople = TestIdentities.All.Select(p => new { p.Id, p.DisplayId, p.Name, p.FailsSignIn }),
            register = new { source = register.Source, retrieved = register.Retrieved, count = register.All.Count },
        }));

        // Every financial institution licensed by the National Bank of Ethiopia, for choosing at sign-up.
        open.MapGet("/register", (InstitutionRegister register) => Results.Json(new
        {
            source = register.Source,
            retrieved = register.Retrieved,
            categories = InstitutionRegister.CategoryLabels.Select(c => new { key = c.Key, label = c.Value }),
            institutions = register.All,
        }));

        open.MapGet("/answers", (string? q, StageKey? stage, AnswersService a) => Results.Json(new { articles = a.Search(q, stage), error = a.ExplainError(q) }));
        open.MapGet("/answers/all", (AnswersService a) => Results.Json(new { articles = a.Articles, errors = a.AllErrors }));
        open.MapGet("/answers/{articleId}", (string articleId, AnswersService a) =>
            a.Get(articleId) is { } art ? Results.Json(art) : Results.Json(new { message = "That article wasn't found." }, statusCode: 404));

        // ---- connection requests: institutions see their own, the onboarding team sees all
        var api = app.MapGroup("/api").RequireAuthorization(Policies.SignedIn).RequireRateLimiting("api");
        api.MapGet("/requests", (HttpContext ctx, OnboardingService s) => Results.Json(s.List(ctx.RequireActor())));
        api.MapGet("/requests/{id}", (string id, HttpContext ctx, OnboardingService s) => Results.Json(s.Get(id, ctx.RequireActor())));
        api.MapGet("/requests/{id}/documents/{docId}", (string id, string docId, HttpContext ctx, OnboardingService s) =>
        {
            var f = s.GetDocument(id, docId, ctx.RequireActor());
            return f is null
                ? Results.Json(new { message = "There's no stored file for this document." }, statusCode: 404)
                : Results.File(f.Content, f.ContentType, f.FileName);
        });
        api.MapPost("/requests/{id}/data-access/preview", (string id, DataAccessInput input, HttpContext ctx, OnboardingService s) =>
            Results.Json(s.PreviewAccess(id, input, ctx.RequireActor())));

        // ---- institution actions
        var inst = app.MapGroup("/api/requests/{id}").RequireAuthorization(Policies.Institution).RequireRateLimiting("api");
        inst.MapPut("/profile", (string id, ProfileInput input, HttpContext ctx, OnboardingService s) => { s.UpdateProfile(id, input, ctx.RequireActor()); return Results.NoContent(); });
        inst.MapPost("/documents", async (string id, HttpContext ctx, OnboardingService s) =>
        {
            if (!ctx.Request.HasFormContentType) throw PortalException.Invalid("Upload the file as a form.", "file");
            var form = await ctx.Request.ReadFormAsync();
            var file = form.Files.GetFile("file") ?? throw PortalException.Invalid("Choose a file to upload.", "file");
            if (file.Length > Catalog.MaxUploadBytes) throw PortalException.Invalid("That file is over 10 MB. Please upload a smaller copy.", "file");
            using var ms = new MemoryStream();
            await file.CopyToAsync(ms);
            s.AddDocument(id, new UploadInput(form["kind"].ToString(), file.FileName, ms.ToArray()), ctx.RequireActor());
            return Results.NoContent();
        });
        inst.MapPut("/data-access", (string id, DataAccessInput input, HttpContext ctx, OnboardingService s) => { s.SetDataAccess(id, input, ctx.RequireActor()); return Results.NoContent(); });
        inst.MapPut("/keys", (string id, KeysInput input, HttpContext ctx, OnboardingService s) => { s.SetKeys(id, input, ctx.RequireActor()); return Results.NoContent(); });
        inst.MapPut("/app", (string id, AppInput input, HttpContext ctx, OnboardingService s) => Results.Json(s.RegisterApp(id, input, ctx.RequireActor())));
        inst.MapPost("/go-live", (string id, GoLiveInput input, HttpContext ctx, OnboardingService s) => { s.RequestGoLive(id, input, ctx.RequireActor()); return Results.NoContent(); });
        inst.MapPost("/questions", (string id, QuestionInput input, HttpContext ctx, OnboardingService s) => Results.Json(s.Ask(id, input, ctx.RequireActor())));

        // ---- onboarding team actions
        var team = app.MapGroup("/api").RequireAuthorization(Policies.Team).RequireRateLimiting("api");
        team.MapGet("/team/queue", (HttpContext ctx, OnboardingService s) => Results.Json(s.Queue(ctx.RequireActor())));
        team.MapGet("/metrics", (MetricsService m) => Results.Json(m.Compute()));
        team.MapPost("/requests/{id}/review/documents", (string id, ReviewInput input, HttpContext ctx, OnboardingService s) => { s.ReviewDocuments(id, input, ctx.RequireActor()); return Results.NoContent(); });
        team.MapPost("/requests/{id}/review/data-access", (string id, ReviewInput input, HttpContext ctx, OnboardingService s) => { s.ReviewDataAccess(id, input, ctx.RequireActor()); return Results.NoContent(); });
        team.MapPost("/requests/{id}/review/go-live", (string id, ReviewInput input, HttpContext ctx, OnboardingService s) => { s.ReviewGoLive(id, input, ctx.RequireActor()); return Results.NoContent(); });
        team.MapPost("/requests/{id}/questions/{qid}/answer", (string id, string qid, AnswerInput input, HttpContext ctx, OnboardingService s) => { s.Answer(id, qid, input, ctx.RequireActor()); return Results.NoContent(); });
    }

    /// <summary>Turns problems the person can fix into JSON with a friendly message and the field to highlight.</summary>
    public static IApplicationBuilder UseFriendlyErrors(this IApplicationBuilder app) => app.Use(async (ctx, next) =>
    {
        try
        {
            await next();
        }
        catch (PortalException ex) when (!ctx.Response.HasStarted)
        {
            ctx.Response.StatusCode = ex.Status;
            await ctx.Response.WriteAsJsonAsync(new { message = ex.Message, field = ex.Field });
        }
        catch (BadHttpRequestException ex) when (!ctx.Response.HasStarted)
        {
            ctx.Response.StatusCode = ex.StatusCode == 413 ? 413 : 400;
            await ctx.Response.WriteAsJsonAsync(new { message = ex.StatusCode == 413 ? "That's too large to upload." : "We couldn't read that request." });
        }
    });
}
