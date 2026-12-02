// Sample Bank: a tiny "open an account" app that verifies people with Fayda sign-in through the .NET connector.
// Part of ReadyLink. Independent prototype for KAMA FaydaVerse 02. Not affiliated with Fayda or the National ID Program.
//
//   dotnet run -- register   registers this app through the portal's API (the same calls the portal's pages make)
//   dotnet run               starts the app on http://localhost:5090
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using ReadyLink.Connector;
using ReadyLink.Connector.Jose;

var builder = WebApplication.CreateBuilder(args);
var cfg = builder.Configuration.GetSection("Fayda");
var dataDir = Path.Combine(builder.Environment.ContentRootPath, "App_Data");
Directory.CreateDirectory(dataDir);
var keyPath = Path.Combine(dataDir, "private-key.json");
var settingsPath = Path.Combine(dataDir, "fayda.json");
var redirectUri = cfg["RedirectUri"] ?? "http://localhost:5090/callback";
var claims = cfg.GetSection("Claims").Get<List<string>>() ?? new List<string> { "name", "birthdate" };

if (args.Contains("register"))
{
    await Register();
    return;
}

var app = builder.Build();
var pending = new ConcurrentDictionary<string, SignInRequest>();
FaydaConnectClient? fayda = null;

FaydaConnectClient Client()
{
    if (fayda is not null) return fayda;
    var s = JsonNode.Parse(File.ReadAllText(settingsPath))!;
    fayda = new FaydaConnectClient(new FaydaConnectOptions
    {
        Authority = s["authority"]!.GetValue<string>(),
        ClientId = s["clientId"]!.GetValue<string>(),
        RedirectUri = redirectUri,
        SigningKey = RsaJwk.Parse(File.ReadAllText(keyPath)),
        Claims = claims,
    }, new HttpClient());
    return fayda;
}

app.MapGet("/", () => File.Exists(settingsPath)
    ? Page("Open an account", """
        <h1>Open an account in minutes</h1>
        <p class="lead">Verify who you are with your national ID. No branch visit, no photocopies.</p>
        <a class="button" href="/signin">Verify with Fayda (test)</a>
        <p class="muted">This sample app uses the ReadyLink test sign-in service. Pick a test person and use the code 111111.</p>
        """)
    : Page("Not connected yet", """
        <h1>Not connected yet</h1>
        <p>Start the portal, then register this app with <code>dotnet run -- register</code>, then start it again.</p>
        """));

app.MapGet("/signin", async () =>
{
    foreach (var (k, v) in pending) if (v.CreatedAt < DateTimeOffset.UtcNow.AddMinutes(-10)) pending.TryRemove(k, out _);
    try
    {
        var s = await Client().BeginSignInAsync();
        pending[s.State] = s;
        return Results.Redirect(s.AuthorizationUrl);
    }
    catch (FaydaConnectException ex)
    {
        return Problem(ex);
    }
});

app.MapGet("/callback", async (HttpRequest req) =>
{
    var q = req.Query.ToDictionary(kv => kv.Key, kv => (string?)kv.Value.ToString());
    if (!q.TryGetValue("state", out var state) || state is null || !pending.TryRemove(state, out var p))
        return Page("Please start again", """<h1>Please start again</h1><p>This sign-in has expired or was already used.</p><a class="button" href="/signin">Start again</a>""");
    try
    {
        var result = await Client().CompleteSignInAsync(q, p);
        var rows = new StringBuilder();
        foreach (var (key, value) in result.Claims)
        {
            if (key == "sub" || value is null) continue;
            var shown = key switch
            {
                "address" => E(value["formatted"]?.GetValue<string>()),
                "picture" => $"<img src=\"{E(value.GetValue<string>())}\" alt=\"Photo\" width=\"64\" height=\"64\">",
                _ => E(value is JsonValue v && v.TryGetValue<string>(out var s) ? s : value.ToJsonString()),
            };
            rows.Append($"<tr><th>{E(Label(key))}</th><td>{shown}</td></tr>");
        }
        return Page("Verified", $"""
            <h1>Welcome, {E(result.GetClaim("name") ?? "customer")}</h1>
            <p class="lead">Your identity is verified. These details came signed from the sign-in service:</p>
            <table>{rows}</table>
            <p class="muted">Your ID for this bank: <code>{E(result.Subject)}</code>. Signed in with {E(result.Acr == "mosip:idp:acr:biometrics" ? "fingerprint" : "a one-time code")}.</p>
            <a class="button secondary" href="/">Done</a>
            """);
    }
    catch (FaydaConnectException ex)
    {
        return Problem(ex);
    }
});

app.Run();

// ---------------------------------------------------------------- helpers

static string E(string? s) => WebUtility.HtmlEncode(s ?? "");

static string Label(string claim) => claim switch
{
    "name" => "Name", "birthdate" => "Date of birth", "gender" => "Gender", "phone_number" => "Phone",
    "email" => "Email", "address" => "Address", "picture" => "Photo", _ => claim,
};

static IResult Problem(FaydaConnectException ex) => Page("Sign-in didn't finish", $"""
    <h1>{(ex.Error == "access_denied" ? "You cancelled the sign-in" : "Sign-in didn't finish")}</h1>
    <p class="lead">{E(ex.Description)}</p>
    {(ex.Hint is null ? "" : $"<p class=\"muted\">For developers: {E(ex.Hint)}</p>")}
    <a class="button" href="/signin">Try again</a>
    """);

static IResult Page(string title, string body) => Results.Content($$"""
    <!doctype html>
    <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
    <title>{{E(title)}} | Sample Bank</title>
    <link rel="icon" href="data:,">
    <style>
      :root { color-scheme: light dark; font-family: system-ui, -apple-system, "Segoe UI", sans-serif; }
      body { margin: 0; background: #f4f1ea; color: #222; line-height: 1.5; }
      header { background: #12355b; color: #fff; padding: 1rem max(1rem, 6vw); font-weight: 700; }
      header span { font-weight: 400; opacity: .8; margin-left: .5rem; font-size: .9rem; }
      main { max-width: 36rem; margin: 3rem auto; padding: 0 1rem; }
      h1 { font-size: 1.8rem; line-height: 1.2; margin: 0 0 .5rem; }
      .lead { font-size: 1.1rem; color: #444; }
      .muted { color: #666; font-size: .9rem; }
      .button { display: inline-block; background: #12355b; color: #fff; padding: .75rem 1.25rem; border-radius: .6rem; text-decoration: none; font-weight: 600; margin: .5rem 0 1rem; }
      .button.secondary { background: #fff; color: #12355b; border: 1px solid #c9c2b2; }
      table { border-collapse: collapse; width: 100%; margin: 1rem 0; background: #fff; border-radius: .6rem; overflow: hidden; }
      th, td { text-align: left; padding: .6rem .8rem; border-bottom: 1px solid #eee; } th { width: 40%; color: #555; font-weight: 600; }
      code { overflow-wrap: anywhere; }
      footer { max-width: 36rem; margin: 0 auto 2rem; padding: 0 1rem; color: #777; font-size: .8rem; }
      @media (prefers-color-scheme: dark) { body { background: #15171a; color: #e7e7e7; } .lead { color: #c9c9c9; } table { background: #1f2226; } th, td { border-color: #2c3035; } .button.secondary { background: #1f2226; color: #e7e7e7; border-color: #3a3f45; } }
    </style></head>
    <body><header>Sample Bank<span>A demo app for ReadyLink. Not a real bank.</span></header><main>{{body}}</main><footer>Independent prototype for KAMA FaydaVerse 02. Not affiliated with Fayda or the National ID Program.</footer></body></html>
    """, "text/html; charset=utf-8");

async Task Register()
{
    var portal = (cfg["Portal"] ?? "http://localhost:5080").TrimEnd('/');
    var cookies = new System.Net.CookieContainer();
    using var http = new HttpClient(new HttpClientHandler { CookieContainer = cookies }) { BaseAddress = new Uri(portal + "/") };
    Console.WriteLine($"Registering Sample Bank with {portal}");

    async Task<JsonObject?> Call(HttpResponseMessage res, string what)
    {
        var text = await res.Content.ReadAsStringAsync();
        if (!res.IsSuccessStatusCode)
            throw new InvalidOperationException($"{what} failed ({(int)res.StatusCode}): {text}");
        return string.IsNullOrWhiteSpace(text) ? null : JsonNode.Parse(text) as JsonObject;
    }

    // Every change needs the portal's anti-forgery token, and a fresh one after signing in.
    async Task Csrf()
    {
        var t = await Call(await http.GetAsync("api/auth/csrf"), "Getting a security token");
        http.DefaultRequestHeaders.Remove("X-CSRF-Token");
        http.DefaultRequestHeaders.Add("X-CSRF-Token", t!["token"]!.GetValue<string>());
    }

    var key = File.Exists(keyPath) ? RsaJwk.Parse(File.ReadAllText(keyPath)) : RsaJwk.Generate();
    File.WriteAllText(keyPath, key.ToJson(indented: true));
    Console.WriteLine($"  Private key: {keyPath} (stays here)");

    // The portal account for this demo app. Its password is random and kept next to the app's other local secrets.
    var accountPath = Path.Combine(dataDir, "portal-account.json");
    var account = File.Exists(accountPath) ? JsonNode.Parse(File.ReadAllText(accountPath))!.AsObject() : null;
    await Csrf();
    string id;
    if (account is not null &&
        (await http.PostAsJsonAsync("api/auth/signin", new { email = account["email"]!.GetValue<string>(), password = account["password"]!.GetValue<string>() })).IsSuccessStatusCode)
    {
        await Csrf();
        id = (await Call(await http.GetAsync("api/auth/me"), "Reading the account"))!["requestId"]!.GetValue<string>();
        Console.WriteLine("  Signed in to the existing Sample Bank account.");
    }
    else
    {
        var email = $"samplebank.{Guid.NewGuid():N}"[..20] + "@readylink.example";
        var password = Base64Url.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(24));
        var created = await Call(await http.PostAsJsonAsync("api/auth/signup", new
        {
            name = "Sample Bank developer", email, password, organisationType = "Other", organisationName = $"Sample Bank demo app {Guid.NewGuid().ToString("N")[..4]}",
            useCase = "A demo app that verifies people opening an account online.",
            techContactName = "Sample Bank developers", techContactEmail = "dev@samplebank.example", stack = "dotnet",
        }), "Creating the portal account");
        id = created!["requestId"]!.GetValue<string>();
        File.WriteAllText(accountPath, new JsonObject { ["email"] = email, ["password"] = password }.ToJsonString());
        await Csrf();
        Console.WriteLine($"  Portal account: {email} (password saved in {accountPath})");
    }

    await Call(await http.PutAsJsonAsync($"api/requests/{id}/data-access", new
    {
        claims, authMethods = new[] { "otp" }, purpose = "Verify the identity of people opening an account online.",
    }), "Choosing the data");
    await Call(await http.PutAsJsonAsync($"api/requests/{id}/keys", new { publicKey = key.PublicOnly().ToJson() }), "Adding the key");
    var registered = await Call(await http.PutAsJsonAsync($"api/requests/{id}/app", new
    {
        appName = "Sample Bank (test)", redirectUris = new[] { redirectUri },
    }), "Registering the app");

    var settings = new JsonObject
    {
        ["portal"] = portal,
        ["authority"] = portal + "/sim",
        ["requestId"] = id,
        ["clientId"] = registered!["clientId"]!.GetValue<string>(),
    };
    File.WriteAllText(settingsPath, settings.ToJsonString(new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
    Console.WriteLine($"  Client ID:   {settings["clientId"]}");
    Console.WriteLine($"  Follow it:   {portal}/#/r/{id}/Testing");
    Console.WriteLine("Done. Now run: dotnet run");
}
