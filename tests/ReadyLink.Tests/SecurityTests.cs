using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;
using static ReadyLink.Tests.OnboardingTests;

namespace ReadyLink.Tests;

/// <summary>Tries to get around the portal's protections: other organisations' data, roles, CSRF, lockout, sessions, storage.</summary>
public class SecurityTests : IDisposable
{
    private readonly PortalHarness _h = new();

    public void Dispose() => _h.Dispose();

    private static async Task<string?> Code(HttpResponseMessage res) =>
        (await res.Content.ReadFromJsonAsync<JsonObject>())?["code"]?.GetValue<string>();

    [Fact]
    public async Task Nothing_private_is_readable_without_signing_in()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await _h.Anonymous.GetAsync("/api/requests")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _h.Anonymous.GetAsync("/api/team/queue")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _h.Anonymous.GetAsync("/api/admin/audit")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _h.Anonymous.GetAsync("/api/auth/me")).StatusCode);
        // Public by design: the register, help, and the sign-up page's lists.
        Assert.Equal(HttpStatusCode.OK, (await _h.Anonymous.GetAsync("/api/register")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await _h.Anonymous.GetAsync("/api/meta")).StatusCode);
    }

    [Fact]
    public async Task An_institution_cannot_see_or_touch_another_institutions_request()
    {
        var (a, aId, _) = await _h.SignUpAsync("awash-bank-s-c");
        var (b, bId, _) = await _h.SignUpAsync("dashen-bank-s-c");

        Assert.Equal(HttpStatusCode.NotFound, (await a.GetAsync($"/api/requests/{bId}")).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await Upload(a, bId, "registration", Pdf)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await a.PutAsJsonAsync($"/api/requests/{bId}/keys", new { publicKey = "{}" })).StatusCode);
        var list = await a.GetFromJsonAsync<JsonArray>("/api/requests");
        Assert.Single(list!);
        Assert.Equal(aId, list![0]!["id"]!.GetValue<string>());

        // B's documents stay private too.
        (await Upload(b, bId, "registration", Pdf)).EnsureSuccessStatusCode();
        var docId = (await _h.GetRequestAsync(bId, b))["documents"]!.AsArray()[0]!["item"]!["id"]!.GetValue<string>();
        Assert.Equal(HttpStatusCode.NotFound, (await a.GetAsync($"/api/requests/{bId}/documents/{docId}")).StatusCode);
    }

    [Fact]
    public async Task Roles_are_enforced()
    {
        var (inst, id, _) = await _h.SignUpAsync();
        var (reviewer, _) = await _h.TeamAsync(Roles.Reviewer);

        Assert.Equal(HttpStatusCode.Forbidden, (await inst.GetAsync("/api/team/queue")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await inst.GetAsync("/api/metrics")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await inst.PostAsJsonAsync($"/api/requests/{id}/review/documents", new { approve = true })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await inst.GetAsync("/api/admin/audit")).StatusCode);

        Assert.Equal(HttpStatusCode.Forbidden, (await Upload(reviewer, id, "registration", Pdf)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await reviewer.GetAsync("/api/admin/audit")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await reviewer.GetAsync($"/api/requests/{id}")).StatusCode);
    }

    [Fact]
    public async Task Changes_without_the_anti_forgery_token_are_refused()
    {
        var res = await _h.Raw.PostAsJsonAsync("/api/auth/signin", new { email = "x@y.example", password = "whatever-password" });
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Equal("csrf", await Code(res));

        var signup = await _h.Raw.PostAsJsonAsync("/api/auth/signup", _h.SignUpBody());
        Assert.Equal("csrf", await Code(signup));
    }

    [Fact]
    public async Task Five_wrong_passwords_lock_the_account_and_are_audited()
    {
        var (_, _, email) = await _h.SignUpAsync();
        for (var i = 0; i < AuthService.MaxFailedSignIns; i++)
        {
            var wrong = await _h.Session().PostAsJsonAsync("/api/auth/signin", new { email, password = "not the right password" });
            Assert.Equal(HttpStatusCode.BadRequest, wrong.StatusCode);
        }
        var locked = await _h.Session().PostAsJsonAsync("/api/auth/signin", new { email, password = PortalHarness.Password });
        Assert.Equal(HttpStatusCode.TooManyRequests, locked.StatusCode);

        var (admin, _) = await _h.TeamAsync(Roles.Admin);
        var audit = await admin.GetFromJsonAsync<JsonArray>($"/api/admin/audit?action=account.locked");
        Assert.Contains(audit!, e => e!["user"]!.GetValue<string>() == email);
    }

    [Fact]
    public async Task Unknown_emails_and_wrong_passwords_get_the_same_answer()
    {
        var (_, _, email) = await _h.SignUpAsync();
        var a = await (await _h.Session().PostAsJsonAsync("/api/auth/signin", new { email, password = "wrong wrong wrong" })).Content.ReadFromJsonAsync<JsonObject>();
        var b = await (await _h.Session().PostAsJsonAsync("/api/auth/signin", new { email = "nobody@nowhere.example", password = "wrong wrong wrong" })).Content.ReadFromJsonAsync<JsonObject>();
        Assert.Equal(a!["message"]!.GetValue<string>(), b!["message"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("short1", "12 characters")]
    [InlineData("password1234", "too common")]
    [InlineData("aaaaaaaaaaaaaaaa", "too easy")]
    public async Task Weak_passwords_are_refused(string password, string expected)
    {
        var res = await _h.Anonymous.PostAsJsonAsync("/api/auth/signup", _h.SignUpBody(password: password));
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        var body = await res.Content.ReadFromJsonAsync<JsonObject>();
        Assert.Equal("password", body!["field"]!.GetValue<string>());
        Assert.Contains(expected, body["message"]!.GetValue<string>());
    }

    [Fact]
    public async Task An_organisation_registers_once_and_licensed_institutions_come_from_the_register()
    {
        await _h.SignUpAsync("commercial-bank-of-ethiopia");
        var again = await _h.Session().PostAsJsonAsync("/api/auth/signup", _h.SignUpBody("commercial-bank-of-ethiopia"));
        Assert.Equal(HttpStatusCode.Conflict, again.StatusCode);
        Assert.Contains("invite", (await again.Content.ReadFromJsonAsync<JsonObject>())!["message"]!.GetValue<string>());

        var typedBank = await _h.Session().PostAsJsonAsync("/api/auth/signup", new
        {
            name = "Abebe Kebede", email = "abebe@new.example", password = PortalHarness.Password, organisationType = "Bank", organisationName = "My Own Bank",
            useCase = "Verify customers when they open an account.", techContactName = "Dev", techContactEmail = "dev@new.example", stack = "php",
        });
        Assert.Equal("registerId", (await typedBank.Content.ReadFromJsonAsync<JsonObject>())!["field"]!.GetValue<string>());

        var impostor = await _h.Session().PostAsJsonAsync("/api/auth/signup", new
        {
            name = "Abebe Kebede", email = "abebe@new.example", password = PortalHarness.Password, organisationType = "Other", organisationName = "Awash Bank S.C.",
            useCase = "Verify customers when they open an account.", techContactName = "Dev", techContactEmail = "dev@new.example", stack = "php",
        });
        Assert.Contains("NBE register", (await impostor.Content.ReadFromJsonAsync<JsonObject>())!["message"]!.GetValue<string>());

        var agency = await _h.Session().PostAsJsonAsync("/api/auth/signup", new
        {
            name = "Abebe Kebede", email = "abebe@agency.example", password = PortalHarness.Password, organisationType = "Government", organisationName = "Addis Ababa Transport Bureau",
            useCase = "Verify residents applying for transport cards.", techContactName = "Dev", techContactEmail = "dev@agency.example", stack = "java",
        });
        agency.EnsureSuccessStatusCode();
    }

    [Fact]
    public async Task Owners_invite_colleagues_with_single_use_links()
    {
        var (owner, id, _) = await _h.SignUpAsync();
        var invite = await (await owner.PostAsJsonAsync("/api/auth/invites", new { email = "colleague@awash.example", name = "Colleague" }))
            .Content.ReadFromJsonAsync<JsonObject>();
        var token = invite!["token"]!.GetValue<string>();

        var info = await _h.Anonymous.GetFromJsonAsync<JsonObject>($"/api/auth/link/{token}");
        Assert.Equal("Awash Bank", info!["organisation"]!.GetValue<string>());

        var colleague = _h.Session();
        (await colleague.PostAsJsonAsync("/api/auth/invite/accept", new { token, name = "Colleague One", password = PortalHarness.Password })).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.OK, (await colleague.GetAsync($"/api/requests/{id}")).StatusCode);

        // The link works once.
        var reuse = await _h.Session().PostAsJsonAsync("/api/auth/invite/accept", new { token, name = "Someone Else", password = PortalHarness.Password });
        Assert.Equal(HttpStatusCode.NotFound, reuse.StatusCode);

        // Only the owner invites.
        var notOwner = await colleague.PostAsJsonAsync("/api/auth/invites", new { email = "third@awash.example" });
        Assert.Equal(HttpStatusCode.Forbidden, notOwner.StatusCode);
    }

    [Fact]
    public async Task Turning_an_account_off_ends_its_sessions()
    {
        var (inst, _, email) = await _h.SignUpAsync();
        var (admin, _) = await _h.TeamAsync(Roles.Admin);
        var people = await admin.GetFromJsonAsync<JsonArray>("/api/auth/people");
        var userId = people!.First(p => p!["email"]!.GetValue<string>() == email)!["id"]!.GetValue<string>();

        (await admin.PostAsync($"/api/admin/users/{userId}/disable", null)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Unauthorized, (await inst.GetAsync("/api/requests")).StatusCode);
        var signIn = await _h.Session().PostAsJsonAsync("/api/auth/signin", new { email, password = PortalHarness.Password });
        Assert.Equal(HttpStatusCode.Forbidden, signIn.StatusCode);

        var self = await admin.PostAsync($"/api/admin/users/{people!.First(p => p!["role"]!.GetValue<string>() == "admin")!["id"]}/disable", null);
        Assert.Equal(HttpStatusCode.Conflict, self.StatusCode);
    }

    [Fact]
    public async Task Changing_a_password_ends_other_sessions_but_keeps_this_one()
    {
        var (first, _, email) = await _h.SignUpAsync();
        var second = await _h.SignInAsync(email);
        (await first.PostAsJsonAsync("/api/auth/password", new { currentPassword = PortalHarness.Password, newPassword = "a brand new long password" })).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.OK, (await first.GetAsync("/api/requests")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await second.GetAsync("/api/requests")).StatusCode);
        await _h.SignInAsync(email, "a brand new long password");
    }

    [Fact]
    public async Task Reset_links_set_a_new_password_once()
    {
        var (_, _, email) = await _h.SignUpAsync();
        var (admin, _) = await _h.TeamAsync(Roles.Admin);
        var userId = (await admin.GetFromJsonAsync<JsonArray>("/api/auth/people"))!.First(p => p!["email"]!.GetValue<string>() == email)!["id"]!.GetValue<string>();
        var token = (await (await admin.PostAsync($"/api/admin/users/{userId}/reset-link", null)).Content.ReadFromJsonAsync<JsonObject>())!["token"]!.GetValue<string>();

        (await _h.Anonymous.PostAsJsonAsync("/api/auth/reset", new { token, password = "reset to something long" })).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.BadRequest, (await _h.Session().PostAsJsonAsync("/api/auth/signin", new { email, password = PortalHarness.Password })).StatusCode);
        await _h.SignInAsync(email, "reset to something long");
        Assert.Equal(HttpStatusCode.NotFound, (await _h.Anonymous.PostAsJsonAsync("/api/auth/reset", new { token, password = "and again something long" })).StatusCode);
    }

    [Fact]
    public async Task The_first_administrator_is_created_from_a_one_time_setup_link()
    {
        var token = _h.Services.GetRequiredService<AuthService>().EnsureFirstAdmin()!;
        var admin = _h.Session();
        var accepted = await (await admin.PostAsJsonAsync("/api/auth/invite/accept", new { token, name = "First Admin", email = "first.admin@readylink.example", password = PortalHarness.Password }))
            .Content.ReadFromJsonAsync<JsonObject>();
        // An administrator must set up two-step sign-in before getting any access.
        Assert.Equal("setup", accepted!["next"]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.Unauthorized, (await admin.GetAsync("/api/auth/me")).StatusCode);
        var secret = Totp.Base32Decode(accepted["setup"]!["key"]!.GetValue<string>());
        (await admin.PostAsJsonAsync("/api/auth/2fa/setup", new { code = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow)) })).EnsureSuccessStatusCode();
        var me = await admin.GetFromJsonAsync<JsonObject>("/api/auth/me");
        Assert.Equal("admin", me!["role"]!.GetValue<string>());
        Assert.Null(_h.Services.GetRequiredService<AuthService>().EnsureFirstAdmin());
    }

    [Fact]
    public async Task The_audit_log_records_sign_ins_and_changes()
    {
        var (inst, id, email) = await _h.SignUpAsync();
        (await Upload(inst, id, "registration", Pdf)).EnsureSuccessStatusCode();
        var (admin, _) = await _h.TeamAsync(Roles.Admin);
        var audit = await admin.GetFromJsonAsync<JsonArray>($"/api/admin/audit?q={Uri.EscapeDataString(email)}");
        var actions = audit!.Select(e => e!["action"]!.GetValue<string>()).ToList();
        Assert.Contains("account.signup", actions);
        Assert.Contains("document.uploaded", actions);
        Assert.All(audit!, e => Assert.NotNull(e!["at"]));
    }

    [Fact]
    public async Task Responses_carry_security_headers_and_safe_cookies()
    {
        var page = await _h.Raw.GetAsync("/");
        Assert.Contains("frame-ancestors 'none'", page.Headers.GetValues("Content-Security-Policy").Single());
        Assert.Equal("DENY", page.Headers.GetValues("X-Frame-Options").Single());
        Assert.Equal("nosniff", page.Headers.GetValues("X-Content-Type-Options").Single());

        var session = _h.Session();
        var res = await session.PostAsJsonAsync("/api/auth/signup", _h.SignUpBody("bunna-bank-s-c"));
        var cookie = res.Headers.GetValues("Set-Cookie").First(c => c.StartsWith("ReadyLink.Session", StringComparison.Ordinal)).ToLowerInvariant();
        Assert.Contains("httponly", cookie);
        Assert.Contains("samesite=strict", cookie);
        Assert.Equal("no-store", (await session.GetAsync("/api/requests")).Headers.CacheControl!.ToString());
    }

    [Fact]
    public async Task Too_many_sign_in_attempts_are_slowed_down()
    {
        using var h = new PortalHarness(signInsPerMinute: 3);
        var statuses = new List<HttpStatusCode>();
        var session = h.Session();
        for (var i = 0; i < 5; i++)
            statuses.Add((await session.PostAsJsonAsync("/api/auth/signin", new { email = "who@example.org", password = "wrong wrong wrong" })).StatusCode);
        Assert.Contains(HttpStatusCode.TooManyRequests, statuses);
    }

    [Fact]
    public async Task Documents_and_the_test_service_key_are_encrypted_at_rest()
    {
        var dir = Path.Combine(Path.GetTempPath(), "readylink-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            using var h = new PortalHarness(storagePath: dir);
            var (inst, id, _) = await h.SignUpAsync();
            var content = Encoding.ASCII.GetBytes("%PDF-1.4\nSECRET-CONTENT-12345\n");
            (await Upload(inst, id, "registration", content)).EnsureSuccessStatusCode();
            await h.Raw.GetAsync("/sim/jwks"); // makes the test service create its signing key

            var stored = Directory.GetFiles(Path.Combine(dir, "uploads"), "*", SearchOption.AllDirectories).Single();
            Assert.DoesNotContain("SECRET-CONTENT", Encoding.ASCII.GetString(File.ReadAllBytes(stored)));

            var docId = (await h.GetRequestAsync(id, inst))["documents"]!.AsArray().First(d => d!["kind"]!.GetValue<string>() == "registration")!["item"]!["id"]!.GetValue<string>();
            Assert.Equal(content, await inst.GetByteArrayAsync($"/api/requests/{id}/documents/{docId}"));
            var (team, _) = await h.TeamAsync();
            Assert.Equal(content, await team.GetByteArrayAsync($"/api/requests/{id}/documents/{docId}"));

            var data = JsonNode.Parse(File.ReadAllText(Path.Combine(dir, "readylink.json")))!;
            var simKey = data["SimulatorSigningKey"]!.GetValue<string>();
            Assert.DoesNotContain("\"d\"", simKey);
            Assert.DoesNotContain("\"kty\"", simKey);       // not the key itself: protected output is base64url, never JSON
            Assert.False(simKey.TrimStart().StartsWith('{'));
            Assert.All(data["Users"]!.AsArray(), u => Assert.StartsWith("pbkdf2-sha256$", u!["PasswordHash"]!.GetValue<string>()));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch (IOException) { }
        }
    }
}
