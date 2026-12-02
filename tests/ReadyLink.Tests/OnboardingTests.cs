using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Domain;

namespace ReadyLink.Tests;

/// <summary>The onboarding journey through the API, from sign-up to live, including the onboarding team's side.</summary>
public class OnboardingTests : IDisposable
{
    internal static readonly byte[] Pdf = Encoding.ASCII.GetBytes("%PDF-1.4\n% test document\n");
    private readonly PortalHarness _h = new();

    public void Dispose() => _h.Dispose();

    internal static string Status(JsonObject view, string stage) =>
        view["stages"]!.AsArray().First(s => s!["key"]!.GetValue<string>() == stage)!["status"]!.GetValue<string>();

    internal static async Task<HttpResponseMessage> Upload(HttpClient session, string id, string kind, byte[] content, string fileName = "doc.pdf")
    {
        var form = new MultipartFormDataContent
        {
            { new StringContent(kind), "kind" },
            { new ByteArrayContent(content) { Headers = { ContentType = new MediaTypeHeaderValue("application/pdf") } }, "file", fileName },
        };
        return await session.PostAsync($"/api/requests/{id}/documents", form);
    }

    [Fact]
    public async Task Signing_up_starts_paperwork_and_technical_setup_together()
    {
        var (session, id, _) = await _h.SignUpAsync("dashen-bank-s-c");
        var view = await _h.GetRequestAsync(id, session);
        Assert.Equal("Dashen Bank", view["profile"]!["name"]!.GetValue<string>());
        Assert.Equal("Bank", view["profile"]!["type"]!.GetValue<string>());
        Assert.Equal("InProgress", Status(view, "Documents"));
        Assert.Equal("InProgress", Status(view, "DataAccess"));
        Assert.Equal("InProgress", Status(view, "Keys"));
        Assert.Equal("Locked", Status(view, "AppSetup"));
        Assert.Equal("Locked", Status(view, "GoLive"));

        var me = await session.GetFromJsonAsync<JsonObject>("/api/auth/me");
        Assert.Equal(id, me!["requestId"]!.GetValue<string>());
        Assert.True(me["isOwner"]!.GetValue<bool>());
    }

    [Fact]
    public async Task Every_institution_type_in_the_register_can_sign_up()
    {
        var register = await _h.Anonymous.GetFromJsonAsync<JsonObject>("/api/register");
        var institutions = register!["institutions"]!.AsArray();
        Assert.Equal(153, institutions.Count);
        foreach (var category in institutions.GroupBy(i => i!["category"]!.GetValue<string>()))
        {
            var entry = category.First()!;
            var (session, id, _) = await _h.SignUpAsync(entry["id"]!.GetValue<string>());
            var view = await _h.GetRequestAsync(id, session);
            Assert.Equal(entry["name"]!.GetValue<string>(), view["profile"]!["name"]!.GetValue<string>());
            Assert.Contains(view["documents"]!.AsArray(), d => d!["kind"]!.GetValue<string>() == "licence");
        }
    }

    [Fact]
    public async Task Sign_up_errors_name_the_field_to_fix()
    {
        var res = await _h.Anonymous.PostAsJsonAsync("/api/auth/signup", new { name = "X", registerId = "awash-bank-s-c" });
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Equal("name", (await res.Content.ReadFromJsonAsync<JsonObject>())!["field"]!.GetValue<string>());
    }

    [Fact]
    public async Task Uploads_are_checked_by_content_not_by_name()
    {
        var (session, id, _) = await _h.SignUpAsync();
        var fake = await Upload(session, id, "registration", Encoding.ASCII.GetBytes("MZ this is an exe"), "registration.pdf");
        Assert.Equal(HttpStatusCode.BadRequest, fake.StatusCode);
        Assert.Contains("PDF, PNG or JPG", (await fake.Content.ReadFromJsonAsync<JsonObject>())!["message"]!.GetValue<string>());

        var wrongKind = await Upload(session, id, "mandate", Pdf); // banks don't need a mandate letter
        Assert.Equal(HttpStatusCode.BadRequest, wrongKind.StatusCode);

        var sneaky = await Upload(session, id, "registration", Pdf, "../../evil<script>.exe");
        sneaky.EnsureSuccessStatusCode();
        var doc = (await _h.GetRequestAsync(id, session))["documents"]!.AsArray().First(d => d!["kind"]!.GetValue<string>() == "registration")!;
        Assert.Equal("evilscript.pdf", doc["item"]!["fileName"]!.GetValue<string>());
    }

    [Fact]
    public async Task Complete_documents_go_to_the_team_and_a_return_counts_against_first_time_complete()
    {
        var (inst, id, _) = await _h.SignUpAsync();
        var (team, _) = await _h.TeamAsync();
        foreach (var kind in new[] { "registration", "licence" }) (await Upload(inst, id, kind, Pdf)).EnsureSuccessStatusCode();
        Assert.Equal("InProgress", Status(await _h.GetRequestAsync(id, inst), "Documents"));
        (await Upload(inst, id, "agreement", Pdf)).EnsureSuccessStatusCode();
        Assert.Equal("WaitingOnTeam", Status(await _h.GetRequestAsync(id, inst), "Documents"));

        var queue = await team.GetFromJsonAsync<JsonArray>("/api/team/queue");
        Assert.Contains(queue!, i => i!["kind"]!.GetValue<string>() == "documents" && i["requestId"]!.GetValue<string>() == id);

        (await team.PostAsJsonAsync($"/api/requests/{id}/review/documents", new { approve = false, note = "Please add the signature page.", returnKinds = new[] { "agreement" } }))
            .EnsureSuccessStatusCode();
        var view = await _h.GetRequestAsync(id, inst);
        Assert.Equal("Returned", Status(view, "Documents"));
        Assert.Equal(1, view["returnedCount"]!.GetValue<int>());
        Assert.Equal("returned", view["next"]!["kind"]!.GetValue<string>());
        Assert.Contains(view["timeline"]!.AsArray(), t => t!["who"]!.GetValue<string>().Contains("onboarding team"));

        (await Upload(inst, id, "agreement", Pdf)).EnsureSuccessStatusCode();
        Assert.Equal("WaitingOnTeam", Status(await _h.GetRequestAsync(id, inst), "Documents"));
        (await team.PostAsJsonAsync($"/api/requests/{id}/review/documents", new { approve = true })).EnsureSuccessStatusCode();
        Assert.Equal("Done", Status(await _h.GetRequestAsync(id, inst), "Documents"));
    }

    [Fact]
    public async Task Sensitive_data_requests_wait_for_a_person()
    {
        var (inst, id, _) = await _h.SignUpAsync();
        var (team, _) = await _h.TeamAsync();
        var preview = await (await inst.PostAsJsonAsync($"/api/requests/{id}/data-access/preview",
            new { claims = new[] { "name", "picture" }, authMethods = new[] { "otp" } })).Content.ReadFromJsonAsync<JsonObject>();
        Assert.False(preview!["autoApproved"]!.GetValue<bool>());

        (await inst.PutAsJsonAsync($"/api/requests/{id}/data-access", new
        {
            claims = new[] { "name", "picture" }, authMethods = new[] { "otp" }, purpose = "Match the customer to their photo at the branch.",
        })).EnsureSuccessStatusCode();
        Assert.Equal("WaitingOnTeam", Status(await _h.GetRequestAsync(id, inst), "DataAccess"));

        (await team.PostAsJsonAsync($"/api/requests/{id}/review/data-access", new { approve = true })).EnsureSuccessStatusCode();
        Assert.Equal("Done", Status(await _h.GetRequestAsync(id, inst), "DataAccess"));
    }

    [Fact]
    public async Task Go_live_needs_both_tracks_and_ends_live_with_metrics()
    {
        var (id, clientId, key) = await _h.RegisterTestAppAsync();
        var inst = _h.Institution!;
        var (team, _) = await _h.TeamAsync();

        var early = await inst.PostAsJsonAsync($"/api/requests/{id}/go-live", new
        {
            securityContactEmail = "security@testbank.example", productionRedirectUris = new[] { "https://app.testbank.example/cb" },
        });
        Assert.Equal(HttpStatusCode.Conflict, early.StatusCode);

        foreach (var kind in new[] { "registration", "licence", "agreement" }) (await Upload(inst, id, kind, Pdf)).EnsureSuccessStatusCode();
        (await team.PostAsJsonAsync($"/api/requests/{id}/review/documents", new { approve = true })).EnsureSuccessStatusCode();

        var connector = _h.Connector(clientId, key);
        var start = await connector.BeginSignInAsync();
        await connector.CompleteSignInAsync(await _h.SignInAtTestServiceAsync(start.AuthorizationUrl), start);
        Assert.Equal("InProgress", Status(await _h.GetRequestAsync(id), "GoLive"));

        var localProd = await inst.PostAsJsonAsync($"/api/requests/{id}/go-live", new
        {
            securityContactEmail = "security@testbank.example", productionRedirectUris = new[] { "http://localhost:3000/cb" },
        });
        Assert.Equal(HttpStatusCode.BadRequest, localProd.StatusCode);

        (await inst.PostAsJsonAsync($"/api/requests/{id}/go-live", new
        {
            securityContactEmail = "security@testbank.example", productionRedirectUris = new[] { "https://app.testbank.example/cb" },
        })).EnsureSuccessStatusCode();
        Assert.Equal("WaitingOnTeam", Status(await _h.GetRequestAsync(id), "GoLive"));

        var frozen = await inst.PutAsJsonAsync($"/api/requests/{id}/keys", new { publicKey = RsaJwk.Generate().PublicOnly().ToJson() });
        Assert.Equal(HttpStatusCode.Conflict, frozen.StatusCode);

        (await team.PostAsJsonAsync($"/api/requests/{id}/review/go-live", new { approve = true })).EnsureSuccessStatusCode();
        var view = await _h.GetRequestAsync(id);
        Assert.Equal("Done", Status(view, "Live"));
        Assert.Equal("done", view["next"]!["kind"]!.GetValue<string>());

        var metrics = await team.GetFromJsonAsync<JsonObject>("/api/metrics");
        Assert.Equal(1, metrics!["live"]!.GetValue<int>());
        Assert.Equal(14, metrics["baselineDays"]!.GetValue<double>());
        Assert.Equal(1.0, metrics["firstTimeComplete"]!["share"]!.GetValue<double>());
    }

    [Fact]
    public async Task Changing_the_key_restarts_the_connection_test()
    {
        var (id, clientId, key) = await _h.RegisterTestAppAsync();
        var connector = _h.Connector(clientId, key);
        var start = await connector.BeginSignInAsync();
        await connector.CompleteSignInAsync(await _h.SignInAtTestServiceAsync(start.AuthorizationUrl), start);
        Assert.Equal("Done", Status(await _h.GetRequestAsync(id), "Testing"));

        (await _h.Institution!.PutAsJsonAsync($"/api/requests/{id}/keys", new { publicKey = RsaJwk.Generate().PublicOnly().ToJson() })).EnsureSuccessStatusCode();
        var view = await _h.GetRequestAsync(id);
        Assert.Equal("InProgress", Status(view, "Testing"));
        Assert.All(view["connection"]!["steps"]!.AsArray(), s => Assert.Equal("waiting", s!["state"]!.GetValue<string>()));
    }

    [Fact]
    public async Task Questions_answered_by_articles_or_the_team_are_counted()
    {
        var (inst, id, _) = await _h.SignUpAsync();
        var (team, _) = await _h.TeamAsync();
        var hub = await _h.Anonymous.GetFromJsonAsync<JsonObject>("/api/answers?q=invalid_client");
        Assert.Equal("invalid_client", hub!["error"]!["code"]!.GetValue<string>());
        Assert.Equal("invalid-client", hub["articles"]!.AsArray()[0]!["id"]!.GetValue<string>());

        (await inst.PostAsJsonAsync($"/api/requests/{id}/questions", new { text = "Why do we get invalid_client?", articleId = "invalid-client" })).EnsureSuccessStatusCode();
        var open = await (await inst.PostAsJsonAsync($"/api/requests/{id}/questions", new { text = "Can we use a stamp instead of a signature?" }))
            .Content.ReadFromJsonAsync<JsonObject>();
        Assert.False(open!["answered"]!.GetValue<bool>());

        var qid = open["id"]!.GetValue<string>();
        (await team.PostAsJsonAsync($"/api/requests/{id}/questions/{qid}/answer", new { text = "We need a signature; a stamp alone isn't enough." })).EnsureSuccessStatusCode();
        var metrics = await team.GetFromJsonAsync<JsonObject>("/api/metrics");
        Assert.Equal(2, metrics!["questions"]!["total"]!.GetValue<int>());
        Assert.Equal(1, metrics["questions"]!["answeredByArticles"]!.GetValue<int>());
        Assert.Equal(1, metrics["questions"]!["answeredByTeam"]!.GetValue<int>());
    }
}
