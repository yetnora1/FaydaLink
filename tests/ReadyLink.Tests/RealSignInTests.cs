using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;
using ReadyLink.Portal.Services;

namespace ReadyLink.Tests;

/// <summary>
/// The administrators' real sign-in test, end to end. The portal's own test sign-in service stands in for Fayda at a
/// public https address, so the console, ReadyLink's key, the .NET connector, the callback and the stored result all run.
/// </summary>
public class RealSignInTests
{
    private const string Host = "esignet.test.example";
    private const string Issuer = $"https://{Host}/sim";
    private const string Console = "/api/admin/integration";

    private sealed class PortalRef { public PortalHarness? Harness; }

    /// <summary>Sends "Fayda" traffic into the portal's test service as if it came through https at <see cref="Host"/>.</summary>
    private sealed class StandInFayda(PortalRef portal) : DelegatingHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var forwarded = new HttpRequestMessage(request.Method, new Uri("http://localhost" + request.RequestUri!.PathAndQuery));
            foreach (var h in request.Headers) forwarded.Headers.TryAddWithoutValidation(h.Key, h.Value);
            if (request.Content is not null)
            {
                forwarded.Content = new ByteArrayContent(await request.Content.ReadAsByteArrayAsync(ct));
                foreach (var h in request.Content.Headers) forwarded.Content.Headers.TryAddWithoutValidation(h.Key, h.Value);
            }
            forwarded.Headers.Add("X-Forwarded-Proto", "https");
            forwarded.Headers.Add("X-Forwarded-Host", Host);
            using var invoker = new HttpMessageInvoker(portal.Harness!.ServerHandler());
            return await invoker.SendAsync(forwarded, ct);
        }
    }

    private static PortalHarness Start()
    {
        var portal = new PortalRef();
        portal.Harness = new PortalHarness(services: s =>
            s.AddHttpClient(SafeHttp.ClientName).ConfigurePrimaryHttpMessageHandler(() => new StandInFayda(portal)));
        return portal.Harness;
    }

    private static async Task<JsonNode> SandboxAsync(HttpClient admin) =>
        (await admin.GetFromJsonAsync<JsonObject>(Console))!["environments"]!.AsArray().First(e => e!["id"]!.GetValue<string>() == "sandbox")!;

    [Fact]
    public async Task An_administrator_completes_a_real_sign_in_and_only_the_detail_names_are_kept()
    {
        using var h = Start();
        var (admin, adminEmail) = await h.TeamAsync(Roles.Admin);

        // A checked environment.
        (await admin.PutAsJsonAsync($"{Console}/environments/sandbox", new { issuer = Issuer })).EnsureSuccessStatusCode();
        var check = await (await admin.PostAsync($"{Console}/environments/sandbox/check", null)).Content.ReadFromJsonAsync<JsonObject>();
        Assert.True(check!["ok"]!.GetValue<bool>(), check.ToJsonString());

        // Not before ReadyLink has a key and a client ID.
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync($"{Console}/environments/sandbox/test-signin", null)).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PutAsJsonAsync($"{Console}/environments/sandbox/test-client", new { clientId = "abc-123" })).StatusCode);

        // ReadyLink's key and return address, ready for Fayda to register.
        (await admin.PostAsync($"{Console}/environments/sandbox/test-client/key", null)).EnsureSuccessStatusCode();
        var testClient = (await SandboxAsync(admin))["testClient"]!;
        var redirect = testClient["redirectUri"]!.GetValue<string>();
        Assert.Equal("http://localhost/integration/callback/sandbox", redirect);
        var publicKey = testClient["registration"]!["publicKey"]!;
        Assert.Null(publicKey["d"]);

        // "Fayda" registers it: here the stand-in learns the key through an ordinary test app with that key and address.
        var (inst, requestId, _) = await h.SignUpAsync();
        await Ok(inst.PutAsJsonAsync($"/api/requests/{requestId}/data-access", new { claims = new[] { "name" }, authMethods = new[] { "otp" }, purpose = "Checking that a real sign-in works end to end." }));
        await Ok(inst.PutAsJsonAsync($"/api/requests/{requestId}/keys", new { publicKey = publicKey.ToJsonString() }));
        var app = await inst.PutAsJsonAsync($"/api/requests/{requestId}/app", new { appName = "ReadyLink connection test", redirectUris = new[] { redirect } });
        app.EnsureSuccessStatusCode();
        var clientId = (await app.Content.ReadFromJsonAsync<JsonObject>())!["clientId"]!.GetValue<string>();
        (await admin.PutAsJsonAsync($"{Console}/environments/sandbox/test-client", new { clientId })).EnsureSuccessStatusCode();

        // Sign in with "Fayda", then come back to the callback (no session cookie, as after a cross-site return).
        var begin = await admin.PostAsync($"{Console}/environments/sandbox/test-signin", null);
        Assert.True(begin.IsSuccessStatusCode, await begin.Content.ReadAsStringAsync());
        var url = (await begin.Content.ReadFromJsonAsync<JsonObject>())!["url"]!.GetValue<string>();
        Assert.StartsWith($"{Issuer}/authorize?", url);
        var back = await h.SignInAtTestServiceAsync(url, expectedRedirect: redirect);
        var callback = await h.Browser.GetAsync($"{redirect}?{string.Join('&', back.Select(kv => $"{kv.Key}={Uri.EscapeDataString(kv.Value ?? "")}"))}");
        Assert.Equal(HttpStatusCode.Redirect, callback.StatusCode);
        Assert.Equal("/#/admin/integration?signin=passed", callback.Headers.Location!.ToString());

        var last = (await SandboxAsync(admin))["testClient"]!["lastTest"]!;
        Assert.True(last["ok"]!.GetValue<bool>(), last.ToJsonString());
        Assert.Equal(adminEmail, last["by"]!.GetValue<string>());
        Assert.Contains("name", last["claims"]!.AsArray().Select(c => c!.GetValue<string>()));
        // The stored state holds names of details only, never values such as the person's name.
        var stored = h.Services.GetRequiredService<ReadyLink.Portal.Data.Store>().Read(d => System.Text.Json.JsonSerializer.Serialize(d.Environments));
        foreach (var person in ReadyLink.Portal.Simulator.TestIdentities.All) Assert.DoesNotContain(person.Name, stored);

        // The state works once.
        var replay = await h.Browser.GetAsync($"{redirect}?state={Uri.EscapeDataString(back["state"]!)}&code=x");
        Assert.Equal("/#/admin/integration?signin=expired", replay.Headers.Location!.ToString());
    }

    private static async Task Ok(Task<HttpResponseMessage> call)
    {
        var res = await call;
        Assert.True(res.IsSuccessStatusCode, $"{(int)res.StatusCode}: {await res.Content.ReadAsStringAsync()}");
    }

    [Fact]
    public async Task A_made_up_state_never_completes_a_test()
    {
        using var h = Start();
        var res = await h.Browser.GetAsync("/integration/callback/sandbox?state=guessed&code=abc");
        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        Assert.Equal("/#/admin/integration?signin=expired", res.Headers.Location!.ToString());
    }
}
