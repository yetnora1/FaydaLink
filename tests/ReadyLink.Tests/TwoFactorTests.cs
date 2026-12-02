using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;

namespace ReadyLink.Tests;

/// <summary>Two-step sign-in: required for the onboarding team, optional for institutions, and hard to get around.</summary>
public class TwoFactorTests : IDisposable
{
    private readonly PortalHarness _h = new();

    public void Dispose() => _h.Dispose();

    private static string Now(byte[] secret) => Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow));

    private static async Task<JsonObject> Json(HttpResponseMessage res) => (await res.Content.ReadFromJsonAsync<JsonObject>())!;

    [Theory]
    [InlineData(59, "94287082")]
    [InlineData(1111111109, "07081804")]
    [InlineData(1234567890, "89005924")]
    [InlineData(2000000000, "69279037")]
    public void Codes_match_the_rfc6238_test_vectors(long unixTime, string expected)
    {
        var secret = Encoding.ASCII.GetBytes("12345678901234567890");
        Assert.Equal(expected, Totp.Code(secret, Totp.StepAt(DateTimeOffset.FromUnixTimeSeconds(unixTime)), digits: 8));
    }

    [Fact]
    public void Base32_round_trips_and_codes_allow_one_step_of_drift_but_no_reuse()
    {
        var secret = Totp.NewSecret();
        Assert.Equal(secret, Totp.Base32Decode(Totp.Base32Encode(secret)));
        var now = DateTimeOffset.UtcNow;
        var step = Totp.StepAt(now);
        Assert.Equal(step - 1, Totp.Match(secret, Totp.Code(secret, step - 1), now, 0));
        Assert.Null(Totp.Match(secret, Totp.Code(secret, step - 2), now, 0));
        Assert.Null(Totp.Match(secret, Totp.Code(secret, step), now, step)); // already used
    }

    [Fact]
    public async Task A_reviewer_without_two_step_sign_in_must_set_it_up_before_any_access()
    {
        _h.CreateUser("new.reviewer@team.example", Roles.Reviewer);
        var session = _h.Session();
        var first = await Json(await session.PostAsJsonAsync("/api/auth/signin", new { email = "new.reviewer@team.example", password = PortalHarness.Password }));
        Assert.Equal("setup", first["next"]!.GetValue<string>());
        Assert.StartsWith("otpauth://totp/ReadyLink:", first["setup"]!["uri"]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.Unauthorized, (await session.GetAsync("/api/team/queue")).StatusCode);

        var secret = Totp.Base32Decode(first["setup"]!["key"]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.BadRequest, (await session.PostAsJsonAsync("/api/auth/2fa/setup", new { code = "000000" })).StatusCode);
        var done = await Json(await session.PostAsJsonAsync("/api/auth/2fa/setup", new { code = Now(secret) }));
        Assert.Equal(10, done["recoveryCodes"]!.AsArray().Count);
        Assert.Equal(HttpStatusCode.OK, (await session.GetAsync("/api/team/queue")).StatusCode);
        Assert.True((await session.GetFromJsonAsync<JsonObject>("/api/auth/me"))!["twoFactorEnabled"]!.GetValue<bool>());
    }

    [Fact]
    public async Task A_code_works_once()
    {
        var (_, email) = await _h.TeamAsync();
        var again = _h.Session();
        await again.PostAsJsonAsync("/api/auth/signin", new { email, password = PortalHarness.Password });
        var reuse = await again.PostAsJsonAsync("/api/auth/2fa/verify", new { code = _h.LastCodes[email] });
        Assert.Equal(HttpStatusCode.BadRequest, reuse.StatusCode);
    }

    [Fact]
    public async Task The_password_step_alone_gives_no_access_and_the_ticket_cannot_be_forged()
    {
        var secret = Totp.NewSecret();
        _h.CreateUser("rev@team.example", Roles.Reviewer, secret);
        var session = _h.Session();
        await session.PostAsJsonAsync("/api/auth/signin", new { email = "rev@team.example", password = PortalHarness.Password });
        Assert.Equal(HttpStatusCode.Unauthorized, (await session.GetAsync("/api/requests")).StatusCode);

        var noTicket = await _h.Session().PostAsJsonAsync("/api/auth/2fa/verify", new { code = Now(secret) });
        Assert.Equal(HttpStatusCode.Unauthorized, noTicket.StatusCode);
    }

    [Fact]
    public async Task Wrong_codes_count_towards_the_lockout()
    {
        var secret = Totp.NewSecret();
        _h.CreateUser("guess@team.example", Roles.Reviewer, secret);
        var session = _h.Session();
        await session.PostAsJsonAsync("/api/auth/signin", new { email = "guess@team.example", password = PortalHarness.Password });
        for (var i = 0; i < AuthService.MaxFailedSignIns; i++)
            Assert.Equal(HttpStatusCode.BadRequest, (await session.PostAsJsonAsync("/api/auth/2fa/verify", new { code = "123456" })).StatusCode);
        var locked = await session.PostAsJsonAsync("/api/auth/2fa/verify", new { code = Now(secret) });
        Assert.Equal(HttpStatusCode.TooManyRequests, locked.StatusCode);
    }

    [Fact]
    public async Task Recovery_codes_work_once()
    {
        _h.CreateUser("lostphone@team.example", Roles.Reviewer);
        var s = _h.Session();
        var setup = await Json(await s.PostAsJsonAsync("/api/auth/signin", new { email = "lostphone@team.example", password = PortalHarness.Password }));
        var secret = Totp.Base32Decode(setup["setup"]!["key"]!.GetValue<string>());
        var codes = (await Json(await s.PostAsJsonAsync("/api/auth/2fa/setup", new { code = Now(secret) })))["recoveryCodes"]!.AsArray();
        var recovery = codes[0]!.GetValue<string>();

        var second = _h.Session();
        await second.PostAsJsonAsync("/api/auth/signin", new { email = "lostphone@team.example", password = PortalHarness.Password });
        (await second.PostAsJsonAsync("/api/auth/2fa/verify", new { code = recovery.ToUpperInvariant() })).EnsureSuccessStatusCode();
        Assert.Equal(9, (await second.GetFromJsonAsync<JsonObject>("/api/auth/me"))!["recoveryCodesLeft"]!.GetValue<int>());

        var third = _h.Session();
        await third.PostAsJsonAsync("/api/auth/signin", new { email = "lostphone@team.example", password = PortalHarness.Password });
        Assert.Equal(HttpStatusCode.BadRequest, (await third.PostAsJsonAsync("/api/auth/2fa/verify", new { code = recovery })).StatusCode);
    }

    [Fact]
    public async Task Institutions_can_turn_two_step_sign_in_on_and_off()
    {
        var (inst, _, email) = await _h.SignUpAsync();
        var setup = await Json(await inst.PostAsync("/api/auth/2fa/enable", null));
        var secret = Totp.Base32Decode(setup["key"]!.GetValue<string>());
        var codes = await Json(await inst.PostAsJsonAsync("/api/auth/2fa/enable/confirm", new { code = Now(secret) }));
        Assert.Equal(10, codes["recoveryCodes"]!.AsArray().Count);

        var next = await Json(await _h.Session().PostAsJsonAsync("/api/auth/signin", new { email, password = PortalHarness.Password }));
        Assert.Equal("verify", next["next"]!.GetValue<string>());

        var recovery = codes["recoveryCodes"]!.AsArray()[0]!.GetValue<string>();
        var wrongPassword = await inst.PostAsJsonAsync("/api/auth/2fa/disable", new { password = "not my password", code = recovery });
        Assert.Equal(HttpStatusCode.BadRequest, wrongPassword.StatusCode);
        (await inst.PostAsJsonAsync("/api/auth/2fa/disable", new { password = PortalHarness.Password, code = recovery })).EnsureSuccessStatusCode();
        var plain = await Json(await _h.Session().PostAsJsonAsync("/api/auth/signin", new { email, password = PortalHarness.Password }));
        Assert.Equal("done", plain["next"]!.GetValue<string>());
    }

    [Fact]
    public async Task The_onboarding_team_cannot_turn_it_off_and_an_admin_reset_ends_sessions()
    {
        var (reviewer, email) = await _h.TeamAsync();
        var refused = await reviewer.PostAsJsonAsync("/api/auth/2fa/disable", new { password = PortalHarness.Password, code = "000000" });
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);

        var (admin, _) = await _h.TeamAsync(Roles.Admin);
        var id = (await admin.GetFromJsonAsync<JsonArray>("/api/auth/people"))!.First(p => p!["email"]!.GetValue<string>() == email)!["id"]!.GetValue<string>();
        (await admin.PostAsync($"/api/admin/users/{id}/reset-2fa", null)).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Unauthorized, (await reviewer.GetAsync("/api/team/queue")).StatusCode);

        var next = await Json(await _h.Session().PostAsJsonAsync("/api/auth/signin", new { email, password = PortalHarness.Password }));
        Assert.Equal("setup", next["next"]!.GetValue<string>());
    }

    [Fact]
    public void Authenticator_secrets_are_stored_encrypted()
    {
        var secret = Totp.NewSecret();
        _h.CreateUser("stored@team.example", Roles.Reviewer, secret);
        var stored = _h.Services.GetRequiredService<Store>().Read(d => d.Users.First(u => u.Email == "stored@team.example").TotpSecret)!;
        Assert.DoesNotContain(Totp.Base32Encode(secret), stored);
    }
}
