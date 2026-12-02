using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using ReadyLink.Connector;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;
using ReadyLink.Portal.Services;

namespace ReadyLink.Tests;

/// <summary>The administrators' connection to the real Fayda service, against a stand-in that serves Fayda's published settings.</summary>
public class IntegrationTests
{
    private const string Issuer = "https://esignet.ida.fayda.et";
    private const string Console = "/api/admin/integration";

    /// <summary>The discovery document esignet.ida.fayda.et published on 2 Dec 2026 (the fields ReadyLink reads).</summary>
    private static JsonObject FaydaDiscovery() => new()
    {
        ["issuer"] = Issuer,
        ["authorization_endpoint"] = $"{Issuer}/authorize",
        ["token_endpoint"] = $"{Issuer}/v1/esignet/oauth/v2/token",
        ["userinfo_endpoint"] = $"{Issuer}/v1/esignet/oidc/userinfo",
        ["jwks_uri"] = $"{Issuer}/.well-known/jwks.json",
        ["pushed_authorization_request_endpoint"] = $"{Issuer}/v1/esignet/oauth/par",
        ["scopes_supported"] = new JsonArray("profile", "email", "phone"),
        ["response_types_supported"] = new JsonArray("code"),
        ["token_endpoint_auth_methods_supported"] = new JsonArray("private_key_jwt"),
        ["token_endpoint_auth_signing_alg_values_supported"] = new JsonArray("RS256"),
        ["id_token_signing_alg_values_supported"] = new JsonArray("RS256"),
        ["userinfo_signing_alg_values_supported"] = new JsonArray("RS256"),
        ["userinfo_encryption_alg_values_supported"] = new JsonArray("RSAXXXXX"),
        ["userinfo_encryption_enc_values_supported"] = new JsonArray("A128GCM"),
        ["acr_values_supported"] = new JsonArray("mosip:idp:acr:static-code", "mosip:idp:acr:generated-code", "mosip:idp:acr:linked-wallet", "mosip:idp:acr:biometrics"),
        ["claims_supported"] = new JsonArray("name", "address", "gender", "birthdate", "picture", "email", "phone_number", "nationality", "individual_id"),
        ["claims_locales_supported"] = new JsonArray("en"),
        ["ui_locales_supported"] = new JsonArray("en"),
        ["code_challenge_methods_supported"] = new JsonArray("S256"),
        ["dpop_signing_alg_values_supported"] = new JsonArray("RS256", "PS256"),
        ["subject_types_supported"] = new JsonArray("pairwise"),
        ["claims_parameter_supported"] = true,
    };

    private sealed class FakeFayda
    {
        public JsonObject Discovery { get; set; } = FaydaDiscovery();
        public string Jwks { get; } = new JsonObject { ["keys"] = new JsonArray(JsonNode.Parse(RsaJwk.Generate().PublicOnly().ToJson())) }.ToJsonString();
        public HttpStatusCode Status { get; set; } = HttpStatusCode.OK;
        public List<string> Requested { get; } = new();
    }

    private sealed class FakeFaydaHandler(FakeFayda fayda) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var url = request.RequestUri!.ToString();
            lock (fayda.Requested) fayda.Requested.Add(url);
            var body = url.EndsWith("/.well-known/openid-configuration") ? fayda.Discovery.ToJsonString()
                : url.EndsWith("/.well-known/jwks.json") ? fayda.Jwks : null;
            var response = new HttpResponseMessage(body is null ? HttpStatusCode.NotFound : fayda.Status)
            {
                Content = new StringContent(body ?? "{}", Encoding.UTF8, "application/json"),
            };
            if (fayda.Status == HttpStatusCode.Redirect) response.Headers.Location = new Uri("https://elsewhere.example/");
            response.Headers.Date = DateTimeOffset.UtcNow;
            return Task.FromResult(response);
        }
    }

    private static (PortalHarness h, FakeFayda fayda) Start()
    {
        var fayda = new FakeFayda();
        var h = new PortalHarness(services: s =>
            s.AddHttpClient(SafeHttp.ClientName).ConfigurePrimaryHttpMessageHandler(() => new FakeFaydaHandler(fayda)));
        return (h, fayda);
    }

    private static async Task<JsonObject> CheckAsync(HttpClient admin, string env = "sandbox")
    {
        var res = await admin.PostAsync($"{Console}/environments/{env}/check", null);
        Assert.True(res.IsSuccessStatusCode, await res.Content.ReadAsStringAsync());
        return (await res.Content.ReadFromJsonAsync<JsonObject>())!;
    }

    private static Dictionary<string, string> Results(JsonObject check) =>
        check["items"]!.AsArray().ToDictionary(i => i!["name"]!.GetValue<string>(), i => i!["result"]!.GetValue<string>());

    [Fact]
    public async Task Only_administrators_reach_the_integration_console()
    {
        var (h, _) = Start();
        using var _h = h;
        Assert.Equal(HttpStatusCode.Unauthorized, (await h.Anonymous.GetAsync(Console)).StatusCode);
        var (institution, id, _) = await h.SignUpAsync();
        Assert.Equal(HttpStatusCode.Forbidden, (await institution.GetAsync(Console)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await institution.PutAsJsonAsync($"{Console}/credentials/{id}/sandbox", new { clientId = "mine-now" })).StatusCode);
        var (reviewer, _) = await h.TeamAsync(Roles.Reviewer);
        Assert.Equal(HttpStatusCode.Forbidden, (await reviewer.GetAsync(Console)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await reviewer.PostAsync($"{Console}/environments/sandbox/check", null)).StatusCode);

        var (admin, _) = await h.TeamAsync(Roles.Admin);
        var overview = (await admin.GetFromJsonAsync<JsonObject>(Console))!;
        Assert.Equal(new[] { "sandbox", "production" }, overview["environments"]!.AsArray().Select(e => e!["id"]!.GetValue<string>()));
        Assert.All(overview["environments"]!.AsArray(), e => Assert.False(e!["enabled"]!.GetValue<bool>()));
        Assert.Equal(Issuer, overview["knownIssuer"]!.GetValue<string>());
    }

    [Theory]
    [InlineData("http://esignet.example.et")]
    [InlineData("https://localhost")]
    [InlineData("https://127.0.0.1")]
    [InlineData("https://10.1.2.3")]
    [InlineData("https://192.168.0.10")]
    [InlineData("https://169.254.169.254")]
    [InlineData("https://[::1]")]
    [InlineData("https://user:secret@esignet.example.et")]
    [InlineData("https://esignet.example.et/?next=x")]
    [InlineData("not an address")]
    public void Issuer_must_be_a_public_https_address(string issuer)
    {
        var ex = Assert.Throws<PortalException>(() => IntegrationService.NormaliseIssuer(issuer));
        Assert.Equal(400, ex.Status);
    }

    [Fact]
    public async Task Issuer_is_tidied_and_bad_ones_are_refused_by_the_api()
    {
        Assert.Equal(Issuer, IntegrationService.NormaliseIssuer($" {Issuer}/ "));
        Assert.Equal("https://idp.example.et/v1/esignet", IntegrationService.NormaliseIssuer("https://idp.example.et/v1/esignet/"));

        var (h, fayda) = Start();
        using var _h = h;
        var (admin, _) = await h.TeamAsync(Roles.Admin);
        var res = await admin.PutAsJsonAsync($"{Console}/environments/sandbox", new { issuer = "https://169.254.169.254" });
        Assert.Equal(HttpStatusCode.BadRequest, res.StatusCode);
        Assert.Equal("issuer", (await res.Content.ReadFromJsonAsync<JsonObject>())!["field"]!.GetValue<string>());
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PutAsJsonAsync($"{Console}/environments/staging", new { issuer = Issuer })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsync($"{Console}/environments/sandbox/check", null)).StatusCode); // no issuer yet
        Assert.Empty(fayda.Requested);
    }

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("196.188.1.1", true)]
    [InlineData("172.32.0.1", true)]
    [InlineData("2001:4860:4860::8888", true)]
    [InlineData("10.0.0.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("172.16.5.4", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("::", false)]
    [InlineData("::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fd00::1", false)]
    [InlineData("::ffff:10.0.0.1", false)]
    public void Checks_connect_only_to_public_addresses(string ip, bool expected) =>
        Assert.Equal(expected, SafeHttp.IsPublic(IPAddress.Parse(ip)));

    [Fact]
    public async Task A_passing_check_lets_an_environment_be_offered_to_institutions()
    {
        var (h, fayda) = Start();
        using var _h = h;
        var (admin, _) = await h.TeamAsync(Roles.Admin);
        var (id, _, _) = await h.RegisterTestAppAsync();

        (await admin.PutAsJsonAsync($"{Console}/environments/sandbox", new { issuer = $"{Issuer}/" })).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PutAsJsonAsync($"{Console}/environments/sandbox", new { enabled = true })).StatusCode);

        var check = await CheckAsync(admin);
        Assert.True(check["ok"]!.GetValue<bool>(), check.ToJsonString());
        var results = Results(check);
        foreach (var name in new[] { "Discovery document", "Issuer", "Secure endpoints", "Client authentication", "PKCE", "Authorization code flow", "Signed tokens", "Identity details", "Sign-in methods", "Signing keys", "Clock" })
            Assert.Equal("pass", results[name]);
        Assert.Equal("warn", results["Encrypted details"]); // Fayda lists "RSAXXXXX" as its key-wrapping algorithm
        Assert.Equal($"{Issuer}/v1/esignet/oauth/v2/token", check["discovery"]!["tokenEndpoint"]!.GetValue<string>());
        Assert.Equal(1, check["discovery"]!["signingKeys"]!.GetValue<int>());
        Assert.Equal(new[] { $"{Issuer}/.well-known/openid-configuration", $"{Issuer}/.well-known/jwks.json" }, fayda.Requested);

        // Checked but not offered: institutions don't see it yet.
        Assert.Empty((await h.GetRequestAsync(id))["fayda"]!["environments"]!.AsArray());

        (await admin.PutAsJsonAsync($"{Console}/environments/sandbox", new { enabled = true })).EnsureSuccessStatusCode();
        var env = (await h.GetRequestAsync(id))["fayda"]!["environments"]!.AsArray().Single()!;
        Assert.Equal(Issuer, env["issuer"]!.GetValue<string>());
        Assert.Equal($"{Issuer}/v1/esignet/oauth/v2/token", env["endpoints"]!["token"]!.GetValue<string>());
        Assert.Null(env["lastCheck"]); // the check details stay with the administrators

        // A new address hides the environment again until a check of that address passes.
        (await admin.PutAsJsonAsync($"{Console}/environments/sandbox", new { issuer = "https://esignet.example.et" })).EnsureSuccessStatusCode();
        Assert.Empty((await h.GetRequestAsync(id))["fayda"]!["environments"]!.AsArray());
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PutAsJsonAsync($"{Console}/environments/sandbox", new { enabled = true })).StatusCode);

        var audit = (await admin.GetFromJsonAsync<JsonArray>("/api/admin/audit?action=integration."))!;
        Assert.Contains(audit, e => e!["action"]!.GetValue<string>() == "integration.checked");
        Assert.Contains(audit, e => e!["action"]!.GetValue<string>() == "integration.environment_updated");
    }

    [Fact]
    public async Task A_failing_check_keeps_the_environment_hidden()
    {
        var (h, fayda) = Start();
        using var _h = h;
        var (admin, _) = await h.TeamAsync(Roles.Admin);
        (await admin.PutAsJsonAsync($"{Console}/environments/production", new { issuer = Issuer })).EnsureSuccessStatusCode();

        fayda.Discovery["issuer"] = "https://someone-else.example";
        fayda.Discovery["token_endpoint_auth_methods_supported"] = new JsonArray("client_secret_basic");
        fayda.Discovery["token_endpoint"] = "http://esignet.ida.fayda.et/token";
        var check = await CheckAsync(admin, "production");
        Assert.False(check["ok"]!.GetValue<bool>());
        var results = Results(check);
        Assert.Equal("fail", results["Issuer"]);
        Assert.Equal("fail", results["Client authentication"]);
        Assert.Equal("fail", results["Secure endpoints"]);
        Assert.False(results.ContainsKey("Signing keys")); // keys aren't fetched from an insecure document
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PutAsJsonAsync($"{Console}/environments/production", new { enabled = true })).StatusCode);

        fayda.Discovery = FaydaDiscovery();
        fayda.Status = HttpStatusCode.BadGateway;
        check = await CheckAsync(admin, "production");
        Assert.False(check["ok"]!.GetValue<bool>());
        Assert.Contains("502", check["items"]![0]!["detail"]!.GetValue<string>());

        fayda.Status = HttpStatusCode.Redirect;
        check = await CheckAsync(admin, "production");
        Assert.Equal("fail", Results(check)["Discovery document"]);
        Assert.Contains("redirects", check["items"]![0]!["detail"]!.GetValue<string>());
    }

    [Fact]
    public async Task Client_ids_are_recorded_per_institution_and_seen_only_by_it()
    {
        var (h, _) = Start();
        using var _h = h;
        var (admin, _) = await h.TeamAsync(Roles.Admin);
        var (a, _, _) = await h.RegisterTestAppAsync();
        var instA = h.Institution!;
        var (b, _, _) = await h.RegisterTestAppAsync(registerId: "dashen-bank-s-c");
        var instB = h.Institution!;
        var (_, c, _) = await h.SignUpAsync("commercial-bank-of-ethiopia"); // no signing key yet
        var url = $"{Console}/credentials";

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync($"{url}/{a}/sandbox", new { clientId = "has spaces in it" })).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PutAsJsonAsync($"{url}/{a}/sandbox", new { clientId = "<script>" })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PutAsJsonAsync($"{url}/{a}/staging", new { clientId = "abc-123" })).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.PutAsJsonAsync($"{url}/nobody/sandbox", new { clientId = "abc-123" })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PutAsJsonAsync($"{url}/{c}/sandbox", new { clientId = "abc-123" })).StatusCode);

        (await admin.PutAsJsonAsync($"{url}/{a}/sandbox", new { clientId = " Kx9f-awash_01 " })).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PutAsJsonAsync($"{url}/{b}/sandbox", new { clientId = "Kx9f-awash_01" })).StatusCode);

        var viewA = await h.GetRequestAsync(a, instA);
        Assert.Equal("Kx9f-awash_01", viewA["fayda"]!["credentials"]!["sandbox"]!["clientId"]!.GetValue<string>());
        Assert.Contains(viewA["timeline"]!.AsArray(), t => t!["text"]!.GetValue<string>().Contains("Fayda sandbox client ID"));
        Assert.Empty((await h.GetRequestAsync(b, instB))["fayda"]!["credentials"]!.AsObject());
        Assert.Equal(HttpStatusCode.NotFound, (await instB.GetAsync($"/api/requests/{a}")).StatusCode);

        (await admin.DeleteAsync($"{url}/{a}/sandbox")).EnsureSuccessStatusCode();
        Assert.Empty((await h.GetRequestAsync(a, instA))["fayda"]!["credentials"]!.AsObject());
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"{url}/{a}/sandbox")).StatusCode);

        var audit = (await admin.GetFromJsonAsync<JsonArray>("/api/admin/audit?action=integration."))!;
        Assert.Contains(audit, e => e!["action"]!.GetValue<string>() == "integration.credential_set");
        Assert.Contains(audit, e => e!["action"]!.GetValue<string>() == "integration.credential_removed");
    }

    [Fact]
    public async Task The_registration_details_have_what_Fayda_needs_and_no_private_key()
    {
        var (h, _) = Start();
        using var _h = h;
        var (admin, _) = await h.TeamAsync(Roles.Admin);
        var (id, _, _) = await h.RegisterTestAppAsync();
        var (_, waiting, _) = await h.SignUpAsync("dashen-bank-s-c");

        var overview = (await admin.GetFromJsonAsync<JsonObject>(Console))!;
        var institutions = overview["institutions"]!.AsArray();
        var early = institutions.Single(i => i!["requestId"]!.GetValue<string>() == waiting)!["registration"]!;
        Assert.Null(early["publicKey"]);                                         // no key yet, but the organisation details are ready
        Assert.Equal("Dashen Bank", early["partnerPortal"]!["org_name"]!.GetValue<string>()[..11]);
        var pack = institutions.Single(i => i!["requestId"]!.GetValue<string>() == id)!["registration"]!;

        Assert.Equal("Test Bank app", pack["clientName"]!.GetValue<string>());
        Assert.Equal("RSA", pack["publicKey"]!["kty"]!.GetValue<string>());
        Assert.Null(pack["publicKey"]!["d"]);
        Assert.Equal(PortalHarness.Redirect, pack["redirectUris"]![0]!.GetValue<string>());
        Assert.Equal(new[] { "name", "birthdate", "phone_number" }, pack["userClaims"]!.AsArray().Select(x => x!.GetValue<string>()));
        Assert.Equal("mosip:idp:acr:generated-code", pack["authContextRefs"]![0]!.GetValue<string>());
        Assert.Equal("authorization_code", pack["grantTypes"]![0]!.GetValue<string>());
        Assert.Equal("private_key_jwt", pack["clientAuthMethods"]![0]!.GetValue<string>());
        Assert.DoesNotContain("\"d\":", overview.ToJsonString());
    }

    [Fact]
    public async Task The_connector_check_accepts_Faydas_published_settings()
    {
        var fayda = new FakeFayda();
        var client = new FaydaConnectClient(new FaydaConnectOptions
        {
            Authority = Issuer, ClientId = "readylink-test", RedirectUri = "https://app.bank.example/fayda/callback",
            SigningKey = RsaJwk.Generate(), Claims = new List<string> { "name", "phone_number" }, AcrValues = "mosip:idp:acr:generated-code",
        }, new HttpClient(new FakeFaydaHandler(fayda)));

        var checks = await client.CheckAsync();
        Assert.All(checks, c => Assert.True(c.Ok, $"{c.Name}: {c.Detail}"));
        Assert.Contains(checks, c => c.Name == "Provider keys");
    }
}
