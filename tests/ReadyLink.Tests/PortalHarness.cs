using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Web;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.Extensions.DependencyInjection;
using ReadyLink.Connector;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;

namespace ReadyLink.Tests;

/// <summary>Adds the anti-forgery token to API calls that change something, and refreshes it when the signed-in person changes.</summary>
public sealed class CsrfHandler : DelegatingHandler
{
    private string? _token;

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        var path = request.RequestUri!.AbsolutePath;
        if (request.Method != HttpMethod.Get && path.StartsWith("/api/", StringComparison.Ordinal))
        {
            _token ??= await FetchToken(request.RequestUri, ct);
            request.Headers.Remove("X-CSRF-Token");
            request.Headers.Add("X-CSRF-Token", _token);
        }
        var response = await base.SendAsync(request, ct);
        if (path.StartsWith("/api/auth/", StringComparison.Ordinal) && request.Method != HttpMethod.Get) _token = null;
        return response;
    }

    private async Task<string> FetchToken(Uri uri, CancellationToken ct)
    {
        var res = await base.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(uri, "/api/auth/csrf")), ct);
        return (await res.Content.ReadFromJsonAsync<JsonObject>(cancellationToken: ct))!["token"]!.GetValue<string>();
    }
}

/// <summary>Runs the whole portal in memory, starting empty, and drives it the way people would.</summary>
public sealed class PortalHarness : IDisposable
{
    public const string Redirect = "http://localhost:3000/callback";
    public const string Password = "correct horse battery staple";
    private readonly WebApplicationFactory<Program> _factory;
    private int _counter;

    public PortalHarness(string? storagePath = null, int signInsPerMinute = 100_000, Action<IServiceCollection>? services = null,
        IDictionary<string, string>? settings = null)
    {
        _factory = new WebApplicationFactory<Program>().WithWebHostBuilder(b =>
        {
            b.UseSetting("Storage:Path", storagePath ?? "memory");
            b.UseSetting("Security:RequireHttps", "false");
            b.UseSetting("Security:PasswordIterations", "1000");
            b.UseSetting("Security:SignInsPerMinute", signInsPerMinute.ToString());
            b.UseSetting("Security:ApiRequestsPerMinute", "100000");
            b.UseSetting("Security:TestServiceRequestsPerMinute", "100000");
            b.UseSetting("Security:IntegrationChecksPerMinute", "100000");
            foreach (var (key, value) in settings ?? new Dictionary<string, string>()) b.UseSetting(key, value);
            if (services is not null) b.ConfigureTestServices(services);
        });
        Anonymous = Session();
        Browser = _factory.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false, HandleCookies = false });
        Raw = _factory.CreateClient(new WebApplicationFactoryClientOptions { HandleCookies = false });
    }

    /// <summary>A signed-out session with cookies and CSRF handling.</summary>
    public HttpClient Anonymous { get; }
    /// <summary>Plays a person's web browser on the test sign-in pages.</summary>
    public HttpClient Browser { get; }
    /// <summary>No cookies, no CSRF token: for calling the test sign-in service directly and for negative tests.</summary>
    public HttpClient Raw { get; }
    /// <summary>The session of the institution created by <see cref="RegisterTestAppAsync"/>.</summary>
    public HttpClient? Institution { get; private set; }

    public IServiceProvider Services => _factory.Services;

    /// <summary>Sends requests straight into the running portal (for standing in for outside services).</summary>
    public HttpMessageHandler ServerHandler() => _factory.Server.CreateHandler();
    public string Authority => "http://localhost/sim";

    /// <summary>A fresh browser-like session (own cookie jar, automatic CSRF token).</summary>
    public HttpClient Session() => _factory.CreateDefaultClient(new CsrfHandler(), new CookieContainerHandler());

    public object SignUpBody(string registerId = "awash-bank-s-c", string? email = null, string password = Password) => new
    {
        name = "Selam Bekele", email = email ?? $"selam{Interlocked.Increment(ref _counter)}@bank.example", password, registerId,
        useCase = "Verify customers when they open an account.", techContactName = "Dev Lead", techContactEmail = "dev@bank.example", stack = "dotnet",
    };

    /// <summary>Signs up an institution (choosing it from the NBE register). Returns its session, request ID and email.</summary>
    public async Task<(HttpClient session, string requestId, string email)> SignUpAsync(string registerId = "awash-bank-s-c")
    {
        var session = Session();
        var email = $"owner{Interlocked.Increment(ref _counter)}@{registerId}.example";
        var res = await session.PostAsJsonAsync("/api/auth/signup", SignUpBody(registerId, email));
        Assert.True(res.IsSuccessStatusCode, await res.Content.ReadAsStringAsync());
        var id = (await res.Content.ReadFromJsonAsync<JsonObject>())!["requestId"]!.GetValue<string>();
        return (session, id, email);
    }

    /// <summary>Authenticator secrets of the team accounts made by <see cref="TeamAsync"/>, by email.</summary>
    public Dictionary<string, byte[]> Secrets { get; } = new();

    /// <summary>The sign-in code each of those accounts last used.</summary>
    public Dictionary<string, string> LastCodes { get; } = new();

    /// <summary>Creates an onboarding-team account (with two-step sign-in on) and signs it in with a code.</summary>
    public async Task<(HttpClient session, string email)> TeamAsync(string role = Roles.Reviewer)
    {
        var email = $"{role}{Interlocked.Increment(ref _counter)}@team.example";
        var secret = Totp.NewSecret();
        CreateUser(email, role, secret);
        Secrets[email] = secret;
        var session = Session();
        var res = await session.PostAsJsonAsync("/api/auth/signin", new { email, password = Password });
        Assert.Equal("verify", (await res.Content.ReadFromJsonAsync<JsonObject>())!["next"]!.GetValue<string>());
        var code = Totp.Code(secret, Totp.StepAt(DateTimeOffset.UtcNow));
        LastCodes[email] = code;
        var verify = await session.PostAsJsonAsync("/api/auth/2fa/verify", new { code });
        Assert.True(verify.IsSuccessStatusCode, await verify.Content.ReadAsStringAsync());
        return (session, email);
    }

    /// <summary>Creates an account directly in the store, optionally with two-step sign-in already on.</summary>
    public void CreateUser(string email, string role, byte[]? totpSecret = null)
    {
        var hash = Services.GetRequiredService<PasswordHasher>().Hash(Password);
        var auth = Services.GetRequiredService<AuthService>();
        Services.GetRequiredService<Store>().Write(d => { auth.CreateUserDirect(d, email, $"Test {role}", role, null, hash, owner: false, totpSecret); });
    }

    public async Task<HttpClient> SignInAsync(string email, string password = Password)
    {
        var session = Session();
        var res = await session.PostAsJsonAsync("/api/auth/signin", new { email, password });
        Assert.True(res.IsSuccessStatusCode, await res.Content.ReadAsStringAsync());
        return session;
    }

    /// <summary>Signs up an institution, chooses data, registers keys and a test app. Returns the request ID, client ID and private key.</summary>
    public async Task<(string id, string clientId, RsaJwk key)> RegisterTestAppAsync(RsaJwk? encryptionKey = null, string[]? claims = null,
        string registerId = "awash-bank-s-c")
    {
        var (session, id, _) = await SignUpAsync(registerId);
        Institution = session;
        (await session.PutAsJsonAsync($"/api/requests/{id}/data-access", new
        {
            claims = claims ?? new[] { "name", "birthdate", "phone_number" }, authMethods = new[] { "otp" },
            purpose = "Verify the identity of new account holders.",
        })).EnsureSuccessStatusCode();
        var key = RsaJwk.Generate();
        (await session.PutAsJsonAsync($"/api/requests/{id}/keys", new { publicKey = key.PublicOnly().ToJson() })).EnsureSuccessStatusCode();
        var app = await session.PutAsJsonAsync($"/api/requests/{id}/app", new
        {
            appName = "Test Bank app", redirectUris = new[] { Redirect }, encryptionPublicKey = encryptionKey?.PublicOnly().ToJson(),
        });
        app.EnsureSuccessStatusCode();
        var clientId = (await app.Content.ReadFromJsonAsync<JsonObject>())!["clientId"]!.GetValue<string>();
        return (id, clientId, key);
    }

    public FaydaConnectClient Connector(string clientId, RsaJwk key, RsaJwk? encryptionKey = null) =>
        new(new FaydaConnectOptions
        {
            Authority = Authority, ClientId = clientId, RedirectUri = Redirect, SigningKey = key, EncryptionKey = encryptionKey,
            Claims = new List<string> { "name", "birthdate", "phone_number" },
        }, _factory.CreateClient());

    /// <summary>Plays the person: opens the sign-in page, signs in as a test person, allows sharing. Returns the callback query.</summary>
    public async Task<Dictionary<string, string?>> SignInAtTestServiceAsync(string authorizationUrl, string person = "t1", string otp = "111111", string action = "allow",
        string expectedRedirect = Redirect)
    {
        var page = await Browser.GetAsync(authorizationUrl);
        var html = await page.Content.ReadAsStringAsync();
        Assert.True(page.StatusCode == HttpStatusCode.OK, html);
        var txn = Regex.Match(html, "name=\"txn\" value=\"([^\"]+)\"").Groups[1].Value;

        var signin = await Browser.PostAsync("/sim/authorize/signin", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["txn"] = txn, ["person"] = person, ["method"] = "otp", ["otp"] = otp,
        }));
        var consentHtml = await signin.Content.ReadAsStringAsync();
        Assert.True(signin.StatusCode == HttpStatusCode.OK, consentHtml);
        Assert.Contains("Share your details", consentHtml);

        var consent = await Browser.PostAsync("/sim/authorize/consent", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["txn"] = txn, ["action"] = action,
        }));
        Assert.Equal(HttpStatusCode.Redirect, consent.StatusCode);
        var location = consent.Headers.Location!.ToString();
        Assert.StartsWith(expectedRedirect, location);
        var q = HttpUtility.ParseQueryString(new Uri(location).Query);
        return q.AllKeys.Where(k => k is not null).ToDictionary(k => k!, k => q[k]);
    }

    public async Task<JsonObject> GetRequestAsync(string id, HttpClient? session = null) =>
        (await (session ?? Institution!).GetFromJsonAsync<JsonObject>($"/api/requests/{id}"))!;

    public void Dispose() => _factory.Dispose();
}
