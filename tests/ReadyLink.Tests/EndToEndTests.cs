using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using ReadyLink.Connector;
using ReadyLink.Connector.Jose;

namespace ReadyLink.Tests;

/// <summary>Real sign-ins through the .NET connector against the test sign-in service.</summary>
public class EndToEndTests : IDisposable
{
    private readonly PortalHarness _h = new();

    public void Dispose() => _h.Dispose();

    [Fact]
    public async Task A_full_sign_in_returns_verified_details_and_passes_the_connection_test()
    {
        var (id, clientId, key) = await _h.RegisterTestAppAsync();
        var connector = _h.Connector(clientId, key);

        var start = await connector.BeginSignInAsync();
        var callback = await _h.SignInAtTestServiceAsync(start.AuthorizationUrl);
        var result = await connector.CompleteSignInAsync(callback, start);

        Assert.Equal("Hana Tesfaye", result.GetClaim("name"));
        Assert.Equal("1992-04-17", result.GetClaim("birthdate"));
        Assert.Equal("+251000000101", result.GetClaim("phone_number"));
        Assert.Null(result.Claims["gender"]); // not requested
        Assert.Equal("mosip:idp:acr:generated-code", result.Acr);
        Assert.Equal(32, result.Subject.Length);

        var view = await _h.GetRequestAsync(id);
        var testing = view["stages"]!.AsArray().First(s => s!["key"]!.GetValue<string>() == "Testing")!;
        Assert.Equal("Done", testing["status"]!.GetValue<string>());
        Assert.All(view["connection"]!["steps"]!.AsArray(), s => Assert.Equal("passed", s!["state"]!.GetValue<string>()));
    }

    [Fact]
    public async Task Encrypted_user_info_is_decrypted_by_the_connector()
    {
        var enc = RsaJwk.Generate(use: "enc", alg: Jwe.Alg);
        var (_, clientId, key) = await _h.RegisterTestAppAsync(encryptionKey: enc);

        var start = await _h.Connector(clientId, key, enc).BeginSignInAsync();
        var callback = await _h.SignInAtTestServiceAsync(start.AuthorizationUrl, person: "t2");
        var result = await _h.Connector(clientId, key, enc).CompleteSignInAsync(callback, start);
        Assert.Equal("Dawit Alemu", result.GetClaim("name"));

        // Without the encryption key, the connector says exactly what's missing.
        var start2 = await _h.Connector(clientId, key).BeginSignInAsync();
        var cb2 = await _h.SignInAtTestServiceAsync(start2.AuthorizationUrl);
        var ex = await Assert.ThrowsAsync<FaydaConnectException>(() => _h.Connector(clientId, key).CompleteSignInAsync(cb2, start2));
        Assert.Equal("encryption_key_missing", ex.Error);
    }

    [Fact]
    public async Task Signing_with_the_wrong_key_fails_with_a_fix_the_institution_can_see()
    {
        var (id, clientId, _) = await _h.RegisterTestAppAsync();
        var wrong = _h.Connector(clientId, RsaJwk.Generate());

        var start = await wrong.BeginSignInAsync();
        var callback = await _h.SignInAtTestServiceAsync(start.AuthorizationUrl);
        var ex = await Assert.ThrowsAsync<FaydaConnectException>(() => wrong.CompleteSignInAsync(callback, start));
        Assert.Equal("invalid_client", ex.Error);
        Assert.Contains("private key", ex.Hint);

        var view = await _h.GetRequestAsync(id);
        var token = view["connection"]!["steps"]!.AsArray().First(s => s!["step"]!.GetValue<string>() == "token")!;
        Assert.Equal("failed", token["state"]!.GetValue<string>());
        Assert.Contains("private key", token["fix"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_code_works_once_and_reuse_revokes_its_tokens()
    {
        var (_, clientId, key) = await _h.RegisterTestAppAsync();
        var connector = _h.Connector(clientId, key);
        var start = await connector.BeginSignInAsync();
        var callback = await _h.SignInAtTestServiceAsync(start.AuthorizationUrl);
        await connector.CompleteSignInAsync(callback, start);

        var ex = await Assert.ThrowsAsync<FaydaConnectException>(() => connector.CompleteSignInAsync(callback, start));
        Assert.Equal("invalid_grant", ex.Error);
    }

    [Fact]
    public async Task A_wrong_pkce_verifier_is_rejected()
    {
        var (_, clientId, key) = await _h.RegisterTestAppAsync();
        var connector = _h.Connector(clientId, key);
        var start = await connector.BeginSignInAsync();
        var callback = await _h.SignInAtTestServiceAsync(start.AuthorizationUrl);
        var tampered = start with { CodeVerifier = Pkce.CreateVerifier() };
        var ex = await Assert.ThrowsAsync<FaydaConnectException>(() => connector.CompleteSignInAsync(callback, tampered));
        Assert.Equal("invalid_grant", ex.Error);
        Assert.Contains("PKCE", ex.Description);
    }

    [Fact]
    public async Task A_replayed_client_assertion_is_rejected()
    {
        var (_, clientId, key) = await _h.RegisterTestAppAsync();
        var connector = _h.Connector(clientId, key);
        var assertion = connector.CreateClientAssertion(_h.Authority + "/token");

        async Task<JsonObject> Post() => (await (await _h.Raw.PostAsync("/sim/token", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code", ["code"] = "nope", ["redirect_uri"] = PortalHarness.Redirect, ["client_id"] = clientId,
            ["client_assertion_type"] = FaydaConnectClient.AssertionType, ["client_assertion"] = assertion, ["code_verifier"] = Pkce.CreateVerifier(),
        }))).Content.ReadFromJsonAsync<JsonObject>())!;

        Assert.Equal("invalid_grant", (await Post())["error"]!.GetValue<string>()); // assertion fine, code bad
        var second = await Post();
        Assert.Equal("invalid_client", second["error"]!.GetValue<string>());
        Assert.Contains("already used", second["error_description"]!.GetValue<string>());
    }

    [Fact]
    public async Task A_cancelled_sign_in_reaches_the_app_as_access_denied()
    {
        var (_, clientId, key) = await _h.RegisterTestAppAsync();
        var connector = _h.Connector(clientId, key);
        var start = await connector.BeginSignInAsync();
        var callback = await _h.SignInAtTestServiceAsync(start.AuthorizationUrl, action: "cancel");
        var ex = await Assert.ThrowsAsync<FaydaConnectException>(() => connector.CompleteSignInAsync(callback, start));
        Assert.Equal("access_denied", ex.Error);
    }

    [Fact]
    public async Task An_unregistered_return_address_stops_at_the_sign_in_service()
    {
        var (id, clientId, key) = await _h.RegisterTestAppAsync();
        var connector = new FaydaConnectClient(new FaydaConnectOptions
        {
            Authority = _h.Authority, ClientId = clientId, RedirectUri = "https://evil.example/cb", SigningKey = key,
        }, _h.Raw);
        var start = await connector.BeginSignInAsync();
        var page = await _h.Browser.GetAsync(start.AuthorizationUrl);
        Assert.Equal(HttpStatusCode.BadRequest, page.StatusCode);
        Assert.Null(page.Headers.Location);

        var view = await _h.GetRequestAsync(id);
        var authorize = view["connection"]!["steps"]!.AsArray().First(s => s!["step"]!.GetValue<string>() == "authorize")!;
        Assert.Equal("failed", authorize["state"]!.GetValue<string>());
    }

    [Fact]
    public async Task Missing_pkce_is_sent_back_to_the_app_as_invalid_request()
    {
        var (_, clientId, _) = await _h.RegisterTestAppAsync();
        var url = $"/sim/authorize?response_type=code&client_id={clientId}&redirect_uri={Uri.EscapeDataString(PortalHarness.Redirect)}&scope=openid&state=s1&nonce=n1";
        var res = await _h.Browser.GetAsync(url);
        Assert.Equal(HttpStatusCode.Redirect, res.StatusCode);
        var location = res.Headers.Location!.ToString();
        Assert.Contains("error=invalid_request", location);
        Assert.Contains("state=s1", location);
    }

    [Fact]
    public async Task Discovery_advertises_what_the_connector_needs()
    {
        var md = await _h.Raw.GetFromJsonAsync<JsonObject>("/sim/.well-known/openid-configuration");
        Assert.Equal("http://localhost/sim", md!["issuer"]!.GetValue<string>());
        Assert.Contains("S256", md["code_challenge_methods_supported"]!.AsArray().Select(x => x!.GetValue<string>()));
        Assert.Contains("private_key_jwt", md["token_endpoint_auth_methods_supported"]!.AsArray().Select(x => x!.GetValue<string>()));
        var jwks = await _h.Raw.GetFromJsonAsync<JsonObject>("/sim/jwks");
        var k = jwks!["keys"]!.AsArray().Single()!.AsObject();
        Assert.Null(k["d"]); // never publish the private part
    }

    [Fact]
    public async Task Claims_outside_the_data_request_are_left_out_and_reported()
    {
        var (id, clientId, key) = await _h.RegisterTestAppAsync(claims: new[] { "name" });
        var connector = _h.Connector(clientId, key); // asks for name, birthdate, phone_number
        var start = await connector.BeginSignInAsync();
        var result = await connector.CompleteSignInAsync(await _h.SignInAtTestServiceAsync(start.AuthorizationUrl), start);
        Assert.Equal("Hana Tesfaye", result.GetClaim("name"));
        Assert.Null(result.Claims["birthdate"]);

        var view = await _h.GetRequestAsync(id);
        Assert.Contains(view["connection"]!["events"]!.AsArray(), e => e!["message"]!.GetValue<string>().Contains("Left out"));
    }
}
