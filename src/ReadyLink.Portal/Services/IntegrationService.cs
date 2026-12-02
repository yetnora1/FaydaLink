using System.Diagnostics;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;

namespace ReadyLink.Portal.Services;

public sealed record EnvironmentInput(string? Issuer, bool? Enabled);
public sealed record CredentialInput(string? ClientId, string? Note);

/// <summary>
/// The connection to the real Fayda sign-in service (eSignet). Administrators set the issuer of each environment,
/// check it against what it publishes, then record the client ID Fayda issues for each institution after registering
/// the institution's public key in Fayda's partner portal.
/// </summary>
public sealed class IntegrationService
{
    public static readonly (string Id, string Name)[] Slots = { ("sandbox", "Fayda sandbox"), ("production", "Fayda production") };

    /// <summary>A Fayda eSignet host whose discovery document was read on 2 Dec 2026. Which environment it is must be confirmed with FaydaVerse.</summary>
    public const string KnownFaydaIssuer = "https://esignet.ida.fayda.et";

    private static readonly string[] StandardClaims = { "name", "birthdate", "gender", "phone_number" };

    private readonly Store _store;
    private readonly AuditLog _audit;
    private readonly TimeProvider _time;
    private readonly IHttpClientFactory _http;

    public IntegrationService(Store store, AuditLog audit, TimeProvider time, IHttpClientFactory http)
    {
        _store = store;
        _audit = audit;
        _time = time;
        _http = http;
    }

    private DateTimeOffset Now => _time.GetUtcNow();

    // ---------------------------------------------------------------- views

    public JsonObject Overview(Actor a)
    {
        RequireAdmin(a);
        return _store.Read(d =>
        {
            var envs = Environments(d);
            var orgs = d.Organisations.ToDictionary(o => o.Id);
            return new JsonObject
            {
                ["knownIssuer"] = KnownFaydaIssuer,
                ["connector"] = new JsonObject
                {
                    ["userinfoEncryptionAlgs"] = new JsonArray(Jwe.SupportedAlgs.Select(x => (JsonNode)x!).ToArray()),
                    ["userinfoEncryptionEncs"] = new JsonArray(Jwe.SupportedEncs.Select(x => (JsonNode)x!).ToArray()),
                },
                ["environments"] = new JsonArray(envs.Select(e => (JsonNode)EnvironmentView(e, full: true)).ToArray()),
                ["institutions"] = new JsonArray(d.Requests.OrderBy(r => r.Profile.Name).Select(r => (JsonNode)new JsonObject
                {
                    ["requestId"] = r.Id,
                    ["name"] = r.Profile.Name,
                    ["type"] = r.Profile.Type,
                    ["live"] = r.LiveAt is not null,
                    ["keyId"] = r.Keys.PublicJwk?.Kid,
                    ["registration"] = RegistrationPack(r),
                    ["credentials"] = CredentialsView(r),
                }).ToArray()),
            };
        });
    }

    /// <summary>Environments an institution may connect to (enabled and checked), with the endpoints they publish.</summary>
    public static JsonArray PublicEnvironments(StoreData d) =>
        new(Environments(d).Where(e => e.Enabled).Select(e => (JsonNode)EnvironmentView(e, full: false)).ToArray());

    public static JsonObject CredentialsView(OnboardingRequest r) => new(r.Credentials.Select(kv =>
        new KeyValuePair<string, JsonNode?>(kv.Key, new JsonObject
        {
            ["clientId"] = kv.Value.ClientId, ["issuedAt"] = kv.Value.IssuedAt, ["note"] = kv.Value.Note,
        })));

    /// <summary>
    /// What Fayda's partner portal needs to register this institution's app, in the field names of eSignet's
    /// OIDC client API: name, public key, return addresses, details, sign-in methods and how the client authenticates.
    /// </summary>
    public static JsonObject? RegistrationPack(OnboardingRequest r)
    {
        if (r.Keys.PublicJwk is null) return null;
        var acrs = (r.DataAccess.AuthMethods.Count > 0 ? r.DataAccess.AuthMethods : new List<string> { "otp" })
            .Select(m => Catalog.AuthMethods.First(x => x.Key == m).Acr);
        var redirects = r.GoLive.ProductionRedirectUris.Count > 0 ? r.GoLive.ProductionRedirectUris : r.App.RedirectUris;
        return new JsonObject
        {
            ["clientName"] = string.IsNullOrEmpty(r.App.AppName) ? r.Profile.Name : r.App.AppName,
            ["organisation"] = r.Profile.Name,
            ["publicKey"] = JsonNode.Parse(r.Keys.PublicJwk.ToJson()),
            ["redirectUris"] = new JsonArray(redirects.Select(u => (JsonNode)u!).ToArray()),
            ["userClaims"] = new JsonArray(r.DataAccess.Claims.Select(c => (JsonNode)c!).ToArray()),
            ["authContextRefs"] = new JsonArray(acrs.Select(c => (JsonNode)c!).ToArray()),
            ["grantTypes"] = new JsonArray("authorization_code"),
            ["clientAuthMethods"] = new JsonArray("private_key_jwt"),
            ["userinfoEncryptionKey"] = r.App.EncryptionJwk is null ? null : JsonNode.Parse(r.App.EncryptionJwk.ToJson()),
        };
    }

    private static JsonObject EnvironmentView(FaydaEnvironment e, bool full)
    {
        var view = new JsonObject
        {
            ["id"] = e.Id,
            ["name"] = e.Name,
            ["issuer"] = e.Issuer,
            ["enabled"] = e.Enabled,
            ["endpoints"] = e.LastCheck?.Discovery is { } dd ? new JsonObject
            {
                ["discovery"] = $"{e.Issuer}/.well-known/openid-configuration",
                ["authorization"] = dd.AuthorizationEndpoint, ["token"] = dd.TokenEndpoint,
                ["userinfo"] = dd.UserinfoEndpoint, ["jwks"] = dd.JwksUri,
            } : null,
            ["claims"] = e.LastCheck?.Discovery is { } dc ? new JsonArray(dc.Claims.Select(c => (JsonNode)c!).ToArray()) : null,
            ["acrValues"] = e.LastCheck?.Discovery is { } da ? new JsonArray(da.AcrValues.Select(c => (JsonNode)c!).ToArray()) : null,
            ["claimsLocales"] = e.LastCheck?.Discovery is { } dl ? new JsonArray(dl.ClaimsLocales.Select(c => (JsonNode)c!).ToArray()) : null,
        };
        if (full)
        {
            view["updatedAt"] = e.UpdatedAt;
            view["updatedBy"] = e.UpdatedBy;
            view["lastCheck"] = e.LastCheck is null ? null : JsonSerializer.SerializeToNode(e.LastCheck, OnboardingService.ViewJson);
        }
        return view;
    }

    // ---------------------------------------------------------------- environments

    public void UpdateEnvironment(Actor a, string id, EnvironmentInput input)
    {
        RequireAdmin(a);
        var issuer = input.Issuer is null ? null : NormaliseIssuer(input.Issuer);
        _store.Write(d =>
        {
            var e = Environments(d).FirstOrDefault(x => x.Id == id) ?? throw PortalException.NotFound("That environment wasn't found.");
            var changes = new List<string>();
            if (issuer is not null && issuer != e.Issuer)
            {
                e.Issuer = issuer;
                e.Enabled = false; // a new address must pass a check before institutions see it
                changes.Add($"issuer set to {issuer}");
            }
            if (input.Enabled is { } enabled && enabled != e.Enabled)
            {
                if (enabled && (e.LastCheck is not { Ok: true } || e.LastCheck.Issuer != e.Issuer))
                    throw PortalException.Conflict("Run a check that passes before offering this environment to institutions.");
                e.Enabled = enabled;
                changes.Add(enabled ? "offered to institutions" : "hidden from institutions");
            }
            if (changes.Count == 0) return;
            e.UpdatedAt = Now;
            e.UpdatedBy = a.Email;
            _audit.Record(d, a, "integration.environment_updated", $"{e.Name}: {string.Join(", ", changes)}.", e.Id);
        });
    }

    /// <summary>
    /// Reads the environment's discovery document and keys, and checks everything ReadyLink's connectors rely on.
    /// Only the saved issuer is fetched, over https, from a public address.
    /// </summary>
    public async Task<JsonObject> CheckAsync(Actor a, string id, CancellationToken ct)
    {
        RequireAdmin(a);
        var (name, issuer) = _store.Read(d =>
        {
            var e = Environments(d).FirstOrDefault(x => x.Id == id) ?? throw PortalException.NotFound("That environment wasn't found.");
            return (e.Name, e.Issuer);
        });
        if (string.IsNullOrEmpty(issuer)) throw PortalException.Invalid("Save the environment's issuer address first.", "issuer");

        var check = new EnvironmentCheck { At = Now, Issuer = issuer };
        void Add(string item, string result, string detail) => check.Items.Add(new CheckItem { Name = item, Result = result, Detail = detail });
        var client = _http.CreateClient(SafeHttp.ClientName);
        var watch = Stopwatch.StartNew();
        JsonObject? md = null;
        DateTimeOffset? serverDate = null;
        var discoveryUrl = $"{issuer}/.well-known/openid-configuration";
        try
        {
            using var res = await client.GetAsync(discoveryUrl, HttpCompletionOption.ResponseHeadersRead, ct);
            serverDate = res.Headers.Date;
            check.Milliseconds = (int)watch.ElapsedMilliseconds;
            if ((int)res.StatusCode is >= 300 and < 400)
                throw new HttpRequestException($"It redirects to {res.Headers.Location}. Use that address.");
            if (!res.IsSuccessStatusCode) throw new HttpRequestException($"Answered {(int)res.StatusCode} {res.ReasonPhrase}.");
            md = JsonNode.Parse(await SafeHttp.ReadLimitedAsync(res, ct)) as JsonObject ?? throw new JsonException("Not a JSON object.");
            Add("Discovery document", "pass", $"Read in {check.Milliseconds} ms.");
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException or OperationCanceledException)
        {
            check.Milliseconds = (int)watch.ElapsedMilliseconds;
            Add("Discovery document", "fail", Explain(ex, check.Milliseconds));
        }

        if (md is not null)
        {
            string S(string key) => md[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : "";
            List<string> L(string key) => (md[key] as JsonArray)?.Select(x => x is JsonValue v && v.TryGetValue<string>(out var s) ? s : "").Where(x => x.Length > 0).ToList() ?? new();

            var summary = new DiscoverySummary
            {
                Issuer = S("issuer"), AuthorizationEndpoint = S("authorization_endpoint"), TokenEndpoint = S("token_endpoint"),
                UserinfoEndpoint = S("userinfo_endpoint"), JwksUri = S("jwks_uri"),
                ParEndpoint = S("pushed_authorization_request_endpoint") is { Length: > 0 } par ? par : null,
                Scopes = L("scopes_supported"), Claims = L("claims_supported"), AcrValues = L("acr_values_supported"),
                ClaimsLocales = L("claims_locales_supported"), UiLocales = L("ui_locales_supported"),
                UserinfoEncryptionAlgs = L("userinfo_encryption_alg_values_supported"), UserinfoEncryptionEncs = L("userinfo_encryption_enc_values_supported"),
                DpopSupported = L("dpop_signing_alg_values_supported").Count > 0,
            };
            check.Discovery = summary;

            Add("Issuer", summary.Issuer.TrimEnd('/') == issuer ? "pass" : "fail",
                summary.Issuer.TrimEnd('/') == issuer ? "Matches." : $"Names {summary.Issuer} instead, so tokens would be refused.");

            var endpoints = new[] { summary.AuthorizationEndpoint, summary.TokenEndpoint, summary.UserinfoEndpoint, summary.JwksUri };
            var allHttps = endpoints.All(e => Uri.TryCreate(e, UriKind.Absolute, out var u) && u.Scheme == "https");
            Add("Secure endpoints", allHttps ? "pass" : "fail", allHttps ? "All https." : "Some endpoints don't use https.");
            var issuerHost = new Uri(issuer).Host;
            var otherHosts = endpoints.Where(e => Uri.TryCreate(e, UriKind.Absolute, out var u) && u.Host != issuerHost).ToList();
            if (otherHosts.Count > 0) Add("Same host", "warn", $"On another host: {string.Join(", ", otherHosts)}.");

            var authOk = L("token_endpoint_auth_methods_supported").Contains("private_key_jwt");
            var algs = L("token_endpoint_auth_signing_alg_values_supported");
            Add("Client authentication", authOk && (algs.Count == 0 || algs.Contains("RS256")) ? "pass" : "fail",
                authOk ? "private_key_jwt with RS256." : "private_key_jwt isn't offered.");
            Add("PKCE", L("code_challenge_methods_supported").Contains("S256") ? "pass" : "fail", "S256 is required.");
            Add("Authorization code flow", L("response_types_supported").Contains("code") ? "pass" : "fail", "response_type=code is required.");
            Add("Signed tokens", L("id_token_signing_alg_values_supported").Contains("RS256") ? "pass" : "fail", "RS256 is required.");

            var missingClaims = StandardClaims.Where(c => !summary.Claims.Contains(c)).ToList();
            Add("Identity details", missingClaims.Count == 0 ? "pass" : "warn",
                missingClaims.Count == 0 ? $"{summary.Claims.Count} offered." : $"Missing {string.Join(", ", missingClaims)}.");
            var supportedAcrs = Catalog.AuthMethods.Where(m => summary.AcrValues.Contains(m.Acr)).Select(m => m.Label).ToList();
            Add("Sign-in methods", supportedAcrs.Count > 0 ? "pass" : "warn",
                supportedAcrs.Count > 0 ? string.Join(", ", supportedAcrs) + "." : "None of ReadyLink's methods are offered.");

            if (summary.UserinfoEncryptionEncs.Count > 0 || summary.UserinfoEncryptionAlgs.Count > 0)
            {
                var encOk = summary.UserinfoEncryptionEncs.Count == 0 || summary.UserinfoEncryptionEncs.Any(Jwe.SupportedEncs.Contains);
                var algOk = summary.UserinfoEncryptionAlgs.Count == 0 || summary.UserinfoEncryptionAlgs.Any(Jwe.SupportedAlgs.Contains);
                Add("Encrypted details", encOk && algOk ? "pass" : "warn", encOk && algOk
                    ? $"{string.Join(", ", summary.UserinfoEncryptionAlgs)} with {string.Join(", ", summary.UserinfoEncryptionEncs)}."
                    : $"Lists {string.Join(", ", summary.UserinfoEncryptionAlgs)} with {string.Join(", ", summary.UserinfoEncryptionEncs)}. Confirm with FaydaVerse before turning on encryption.");
            }

            if (allHttps && !string.IsNullOrEmpty(summary.JwksUri))
            {
                try
                {
                    using var res = await client.GetAsync(summary.JwksUri, HttpCompletionOption.ResponseHeadersRead, ct);
                    res.EnsureSuccessStatusCode();
                    var jwks = JsonNode.Parse(await SafeHttp.ReadLimitedAsync(res, ct)) as JsonObject;
                    summary.SigningKeys = (jwks?["keys"] as JsonArray)?.OfType<JsonObject>().Count(k => k["kty"]?.GetValue<string>() == "RSA") ?? 0;
                    Add("Signing keys", summary.SigningKeys > 0 ? "pass" : "fail", $"{summary.SigningKeys} RSA {(summary.SigningKeys == 1 ? "key" : "keys")}.");
                }
                catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException or OperationCanceledException or InvalidOperationException)
                {
                    Add("Signing keys", "fail", $"Couldn't read them: {ex.Message}");
                }
            }

            if (serverDate is { } date)
            {
                var skew = Math.Abs((Now - date).TotalSeconds);
                Add("Clock", skew <= 30 ? "pass" : "warn", skew < 1.5 ? "In sync." : $"Off by {skew:0} seconds.");
            }
        }

        check.Ok = check.Items.Count > 0 && check.Items.All(i => i.Result != "fail");
        _store.Write(d =>
        {
            var e = Environments(d).First(x => x.Id == id);
            if (e.Issuer != issuer) return; // changed meanwhile; don't attach the result to another address
            e.LastCheck = check;
            if (!check.Ok) e.Enabled = false;
            _audit.Record(d, a, "integration.checked", check.Ok ? $"{name} ({issuer}): passed." : $"{name} ({issuer}): failed. {string.Join(" ", check.Items.Where(i => i.Result == "fail").Select(i => $"{i.Name}: {i.Detail}"))}", id);
        });
        return (JsonObject)JsonSerializer.SerializeToNode(check, OnboardingService.ViewJson)!;
    }

    // ---------------------------------------------------------------- credentials

    public void SetCredential(Actor a, string requestId, string environmentId, CredentialInput input)
    {
        RequireAdmin(a);
        var clientId = (input.ClientId ?? "").Trim();
        if (clientId.Length is < 4 or > 200 || !clientId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~'))
            throw PortalException.Invalid("Paste the client ID exactly as Fayda issued it: letters, digits, - _ . or ~ only.", "clientId");
        var note = (input.Note ?? "").Trim();
        if (note.Length > 300) throw PortalException.Invalid("Keep the note under 300 characters.", "note");
        _store.Write(d =>
        {
            var env = Environments(d).FirstOrDefault(x => x.Id == environmentId) ?? throw PortalException.NotFound("That environment wasn't found.");
            var r = d.Requests.FirstOrDefault(x => x.Id == requestId) ?? throw PortalException.NotFound("That institution wasn't found.");
            if (r.Keys.PublicJwk is null) throw PortalException.Conflict($"{r.Profile.Name} hasn't added a signing key yet, so Fayda can't register it.");
            var clash = d.Requests.FirstOrDefault(x => x.Id != r.Id && x.Credentials.TryGetValue(environmentId, out var c) && c.ClientId == clientId);
            if (clash is not null) throw PortalException.Conflict($"That client ID is already recorded for {clash.Profile.Name}.");
            var replacing = r.Credentials.ContainsKey(environmentId);
            r.Credentials[environmentId] = new IntegrationCredential { ClientId = clientId, IssuedAt = Now, IssuedBy = a.Email, Note = note.Length > 0 ? note : null };
            r.Timeline.Add(new TimelineEvent { At = Now, Who = a.Display, Text = $"{(replacing ? "Updated" : "Added")} the {env.Name} client ID issued by Fayda." });
            _audit.Record(d, a, "integration.credential_set", $"{(replacing ? "Updated" : "Recorded")} the {env.Name} client ID for {r.Profile.Name}.", r.Id);
        });
    }

    public void RemoveCredential(Actor a, string requestId, string environmentId)
    {
        RequireAdmin(a);
        _store.Write(d =>
        {
            var r = d.Requests.FirstOrDefault(x => x.Id == requestId) ?? throw PortalException.NotFound("That institution wasn't found.");
            if (!r.Credentials.Remove(environmentId)) throw PortalException.NotFound("There's no client ID to remove.");
            var name = Environments(d).FirstOrDefault(x => x.Id == environmentId)?.Name ?? environmentId;
            r.Timeline.Add(new TimelineEvent { At = Now, Who = a.Display, Text = $"Removed the {name} client ID." });
            _audit.Record(d, a, "integration.credential_removed", $"Removed the {name} client ID for {r.Profile.Name}.", r.Id);
        });
    }

    // ---------------------------------------------------------------- helpers

    /// <summary>A network failure in words an administrator can act on.</summary>
    private static string Explain(Exception ex, int milliseconds)
    {
        if (ex is TaskCanceledException or OperationCanceledException)
            return milliseconds < SafeHttp.ConnectSeconds * 1000 + 2000
                ? $"Couldn't connect within {SafeHttp.ConnectSeconds} seconds. Check this server can reach it."
                : $"No answer within {SafeHttp.TotalSeconds} seconds.";
        var inner = ex.InnerException?.Message;
        return string.IsNullOrEmpty(inner) || ex.Message.Contains(inner) ? ex.Message : $"{ex.Message} {inner}";
    }

    /// <summary>The two environment slots, created on first use.</summary>
    internal static List<FaydaEnvironment> Environments(StoreData d)
    {
        foreach (var (id, name) in Slots)
            if (d.Environments.All(e => e.Id != id)) d.Environments.Add(new FaydaEnvironment { Id = id, Name = name });
        return Slots.Select(s => d.Environments.First(e => e.Id == s.Id)).ToList();
    }

    /// <summary>An issuer is an https address with a host, no credentials, query or fragment, and no trailing slash.</summary>
    public static string NormaliseIssuer(string value)
    {
        var v = value.Trim().TrimEnd('/');
        if (v.Length == 0) return "";
        if (v.Length > 200 || !Uri.TryCreate(v, UriKind.Absolute, out var u) || string.IsNullOrEmpty(u.Host))
            throw PortalException.Invalid("Enter the issuer as a full address, like https://esignet.example.et", "issuer");
        if (u.Scheme != "https") throw PortalException.Invalid("The issuer must use https.", "issuer");
        if (!string.IsNullOrEmpty(u.UserInfo) || !string.IsNullOrEmpty(u.Query) || !string.IsNullOrEmpty(u.Fragment))
            throw PortalException.Invalid("Remove any user name, ? query or # part from the issuer.", "issuer");
        if (IPAddress.TryParse(u.Host.Trim('[', ']'), out var ip) && !SafeHttp.IsPublic(ip))
            throw PortalException.Invalid("The issuer can't be a private or local network address.", "issuer");
        if (u.IsLoopback || u.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            throw PortalException.Invalid("The issuer can't be this machine.", "issuer");
        return u.GetLeftPart(UriPartial.Path).TrimEnd('/');
    }

    private static void RequireAdmin(Actor a)
    {
        if (!a.IsAdmin) throw new PortalException(403, "Only administrators manage the Fayda integration.");
    }
}
