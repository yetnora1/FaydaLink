using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;

namespace ReadyLink.Tests;

/// <summary>Running on a host whose storage resets: the administrator comes from the deployment settings.</summary>
public class DeploymentTests
{
    private const string Email = "admin@deploy.example";
    private const string Password = "a long and quiet afternoon";

    private static Dictionary<string, string> Settings(string password = Password, string? key = null) => new()
    {
        ["Bootstrap:AdminEmail"] = Email,
        ["Bootstrap:AdminName"] = "Deploy Admin",
        ["Bootstrap:AdminPassword"] = password,
        ["Bootstrap:AdminTotpSecret"] = key ?? "",
    };

    [Fact]
    public async Task The_configured_administrator_signs_in_with_the_configured_authenticator_key()
    {
        var secret = Totp.NewSecret();
        using var h = new PortalHarness(settings: Settings(key: Totp.Base32Encode(secret)));
        _ = h.Anonymous; // starts the app

        var session = h.Session();
        var res = await session.PostAsJsonAsync("/api/auth/signin", new { email = Email, password = Password });
        Assert.Equal("verify", (await res.Content.ReadFromJsonAsync<JsonObject>())!["next"]!.GetValue<string>());
        var verify = await session.PostAsJsonAsync("/api/auth/2fa/verify", new { code = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow)) });
        Assert.True(verify.IsSuccessStatusCode, await verify.Content.ReadAsStringAsync());
        Assert.Equal(HttpStatusCode.OK, (await session.GetAsync("/api/admin/integration")).StatusCode);

        var store = h.Services.GetRequiredService<Store>();
        Assert.Equal(1, store.Read(d => d.Users.Count(u => u.Email == Email && u.Role == Roles.Admin)));
        Assert.False(store.Read(d => d.Tokens.Any(t => t.CreatedBy == "setup"))); // no setup link when the admin exists
        Assert.False(h.Services.GetRequiredService<AuthService>().EnsureConfiguredAdmin(Email, null, Password, null)); // never twice
    }

    [Fact]
    public async Task Without_a_key_the_configured_administrator_sets_up_two_step_sign_in()
    {
        using var h = new PortalHarness(settings: Settings());
        var res = await h.Session().PostAsJsonAsync("/api/auth/signin", new { email = Email, password = Password });
        Assert.Equal("setup", (await res.Content.ReadFromJsonAsync<JsonObject>())!["next"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("Short#pass9", null)]                       // too short
    [InlineData(Password, "NOT-BASE32-!!")]                 // not a key
    [InlineData(Password, "JBSWY3DPEHPK3PXP")]              // 80 bits: too short
    public async Task Weak_settings_are_refused_and_the_setup_link_is_used_instead(string password, string? key)
    {
        using var h = new PortalHarness(settings: Settings(password, key));
        var res = await h.Session().PostAsJsonAsync("/api/auth/signin", new { email = Email, password });
        Assert.False(res.IsSuccessStatusCode);
        var store = h.Services.GetRequiredService<Store>();
        Assert.Empty(store.Read(d => d.Users.ToList()));
        Assert.True(store.Read(d => d.Tokens.Any(t => t.CreatedBy == "setup" && t.UsedAt == null)));
    }
}
