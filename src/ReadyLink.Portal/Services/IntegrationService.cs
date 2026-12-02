using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using Microsoft.AspNetCore.DataProtection;
using ReadyLink.Connector;
using System.Text.Json;
using System.Text.Json.Nodes;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;

namespace ReadyLink.Portal.Services;

public sealed record EnvironmentInput(string? Issuer, bool? Enabled);
public sealed record CredentialInput(string? ClientId, string? Note);
public sealed record TestClientInput(string? ClientId);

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

    /// <summary>Where Fayda sends an administrator back after a real sign-in test: {site}/integration/callback/{environment}.</summary>
    public const string CallbackPath = "/integration/callback";

    private readonly Store _store;
    private readonly AuditLog _audit;
    private readonly TimeProvider _time;
    private readonly IHttpClientFactory _http;
    private readonly IDataProtector _testKeys;
    private readonly ConcurrentDictionary<string, PendingTest> _pending = new();

    private sealed record PendingTest(string EnvironmentId, string By, string Issuer, string ClientId, string ProtectedKey,
        string RedirectUri, SignInRequest Request, DateTimeOffset Expires);

    public IntegrationService(Store store, AuditLog audit, TimeProvider time, IHttpClientFactory http, IDataProtectionProvider protection)
    {
        _store = store;
        _audit = audit;
        _time = time;
        _http = http;
        _testKeys = protection.CreateProtector("ReadyLink.FaydaTestClient");
    }

    private DateTimeOffset Now => _time.GetUtcNow();

    // ---------------------------------------------------------------- views

    public JsonObject Overview(Actor a, string siteUrl)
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
                ["environments"] = new JsonArray(envs.Select(e =>
                {
                    var view = EnvironmentView(e, full: true);
                    view["testClient"] = TestClientView(e, siteUrl);
                    return (JsonNode)view;
                }).ToArray()),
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
    public static JsonObject RegistrationPack(OnboardingRequest r)
    {
        var acrs = (r.DataAccess.AuthMethods.Count > 0 ? r.DataAccess.AuthMethods : new List<string> { "otp" })
            .Select(m => Catalog.AuthMethods.First(x => x.Key == m).Acr);
        var redirects = r.GoLive.ProductionRedirectUris.Count > 0 ? r.GoLive.ProductionRedirectUris : r.App.RedirectUris;
        return new JsonObject
        {
            ["clientName"] = string.IsNullOrEmpty(r.App.AppName) ? r.Profile.Name : r.App.AppName,
            ["organisation"] = r.Profile.Name,
            ["publicKey"] = r.Keys.PublicJwk is null ? null : JsonNode.Parse(r.Keys.PublicJwk.ToJson()), // none until they add a key
            ["redirectUris"] = new JsonArray(redirects.Select(u => (JsonNode)u!).ToArray()),
            ["userClaims"] = new JsonArray(r.DataAccess.Claims.Select(c => (JsonNode)c!).ToArray()),
            ["authContextRefs"] = new JsonArray(acrs.Select(c => (JsonNode)c!).ToArray()),
            ["grantTypes"] = new JsonArray("authorization_code"),
            ["clientAuthMethods"] = new JsonArray("private_key_jwt"),
            ["userinfoEncryptionKey"] = r.App.EncryptionJwk is null ? null : JsonNode.Parse(r.App.EncryptionJwk.ToJson()),
            // The organisation fields FaydaVerse's partner portal asks for, under the names its public web code uses
            // (seen in partner.fayda.et's front end, not in published documentation). Empty ones are still missing.
            ["partnerPortal"] = new JsonObject
            {
                ["org_name"] = r.Profile.Name,
                ["org_type"] = r.Profile.Type,
                ["registration_number"] = r.Profile.RegistrationNumber,
                ["tax_id"] = r.Profile.TaxId,
                ["establishment_legislation_no"] = r.Profile.LegislationNumber,
                ["legal_contact_name"] = r.Profile.LegalContactName,
                ["legal_contact_phone"] = r.Profile.LegalContactPhone,
                ["technical_contact_name"] = r.Profile.TechContactName,
                ["technical_contact_phone"] = r.Profile.TechContactPhone,
                ["technical_contact_email"] = r.Profile.TechContactEmail,
                ["use_case"] = r.Profile.UseCase,
                ["organization_description"] = r.Profile.Description,
                ["redirect_url"] = redirects.FirstOrDefault(),
                ["website"] = r.Profile.Website,
                ["address"] = r.Profile.Address,
            },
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
            var idAlgs = L("id_token_signing_alg_values_supported");
            Add("Signed tokens", idAlgs.Contains("RS256") || idAlgs.Contains("PS256") ? "pass" : "fail", "RS256 or PS256 is required.");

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

    // ---------------------------------------------------------------- real sign-in test

    /// <summary>
    /// ReadyLink's own client in an environment: its public key and return address for Fayda to register, the client
    /// ID Fayda issued, and the last real sign-in test. Values of personal details are never kept.
    /// </summary>
    private JsonObject TestClientView(FaydaEnvironment e, string siteUrl)
    {
        var redirect = $"{siteUrl.TrimEnd('/')}{CallbackPath}/{e.Id}";
        JsonNode? registration = null;
        if (e.TestSigningKey is not null)
        {
            var publicKey = RsaJwk.Parse(_testKeys.Unprotect(e.TestSigningKey)).PublicOnly();
            registration = new JsonObject
            {
                ["clientName"] = "ReadyLink connection test",
                ["publicKey"] = JsonNode.Parse(publicKey.ToJson()),
                ["redirectUris"] = new JsonArray(redirect),
                ["userClaims"] = new JsonArray("name"),
                ["authContextRefs"] = new JsonArray("mosip:idp:acr:generated-code"),
                ["grantTypes"] = new JsonArray("authorization_code"),
                ["clientAuthMethods"] = new JsonArray("private_key_jwt"),
            };
        }
        return new JsonObject
        {
            ["redirectUri"] = redirect,
            ["registration"] = registration,
            ["clientId"] = e.TestClientId,
            ["lastTest"] = e.LastSignInTest is null ? null : JsonSerializer.SerializeToNode(e.LastSignInTest, OnboardingService.ViewJson),
        };
    }

    /// <summary>Creates ReadyLink's signing key for this environment (or a new one, which needs registering again).</summary>
    public void PrepareTestClient(Actor a, string id)
    {
        RequireAdmin(a);
        var key = RsaJwk.Generate();
        _store.Write(d =>
        {
            var e = Environments(d).FirstOrDefault(x => x.Id == id) ?? throw PortalException.NotFound("That environment wasn't found.");
            var replacing = e.TestSigningKey is not null;
            e.TestSigningKey = _testKeys.Protect(key.ToJson());
            if (replacing) e.TestClientId = null; // the old registration no longer matches
            _audit.Record(d, a, "integration.test_client_key", $"{e.Name}: {(replacing ? "new" : "created")} ReadyLink's signing key {key.Kid} for sign-in tests.", e.Id);
        });
    }

    public void SetTestClientId(Actor a, string id, TestClientInput input)
    {
        RequireAdmin(a);
        var clientId = (input.ClientId ?? "").Trim();
        if (clientId.Length > 0 && (clientId.Length is < 4 or > 200 || !clientId.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.' or '~')))
            throw PortalException.Invalid("Paste the client ID exactly as Fayda issued it: letters, digits, - _ . or ~ only.", "clientId");
        _store.Write(d =>
        {
            var e = Environments(d).FirstOrDefault(x => x.Id == id) ?? throw PortalException.NotFound("That environment wasn't found.");
            if (e.TestSigningKey is null) throw PortalException.Conflict("Create ReadyLink's key and register it with Fayda first.");
            e.TestClientId = clientId.Length > 0 ? clientId : null;
            _audit.Record(d, a, "integration.test_client_id", clientId.Length > 0 ? $"{e.Name}: recorded ReadyLink's client ID." : $"{e.Name}: removed ReadyLink's client ID.", e.Id);
        });
    }

    /// <summary>Starts a real sign-in: returns Fayda's sign-in address. The pending sign-in lives in memory for 10 minutes.</summary>
    public async Task<string> BeginTestSignInAsync(Actor a, string id, string siteUrl, CancellationToken ct)
    {
        RequireAdmin(a);
        var (issuer, clientId, key) = _store.Read(d =>
        {
            var e = Environments(d).FirstOrDefault(x => x.Id == id) ?? throw PortalException.NotFound("That environment wasn't found.");
            if (currentCheckFailed(e)) throw PortalException.Conflict("Run a check that passes first.");
            if (e.TestSigningKey is null || e.TestClientId is null) throw PortalException.Conflict("Register ReadyLink with Fayda and add its client ID first.");
            return (e.Issuer, e.TestClientId, e.TestSigningKey);
        });
        foreach (var (state, p) in _pending) if (p.Expires < Now) _pending.TryRemove(state, out _);
        if (_pending.Count >= 50) throw PortalException.Conflict("Too many sign-in tests are waiting. Try again in a few minutes.");

        var redirect = $"{siteUrl.TrimEnd('/')}{CallbackPath}/{id}";
        SignInRequest request;
        try { request = await TestClient(issuer, clientId, key, redirect).BeginSignInAsync(ct); }
        catch (Exception ex) when (ex is FaydaConnectException or HttpRequestException or TaskCanceledException)
        {
            throw PortalException.Conflict($"Couldn't start the sign-in: {(ex is FaydaConnectException f ? f.Description : ex.Message)}");
        }
        _pending[request.State] = new PendingTest(id, a.Email, issuer, clientId, key, redirect, request, Now + TimeSpan.FromMinutes(10));
        _store.Write(d => _audit.Record(d, a, "integration.signin_test_started", $"Started a real sign-in test at {issuer}.", id));
        return request.AuthorizationUrl;

        static bool currentCheckFailed(FaydaEnvironment e) => e.LastCheck is not { Ok: true } || e.LastCheck.Issuer != e.Issuer;
    }

    /// <summary>Finishes a sign-in test on Fayda's return. Keeps the outcome and the names of the details returned, not their values.</summary>
    public async Task<SignInTest> CompleteTestSignInAsync(string id, IReadOnlyDictionary<string, string?> query, CancellationToken ct)
    {
        query.TryGetValue("state", out var state);
        if (string.IsNullOrEmpty(state) || !_pending.TryRemove(state, out var p) || p.EnvironmentId != id || p.Expires < Now)
            throw PortalException.Invalid("This sign-in test has expired or was already used. Start a new one from the Integration page.");

        var watch = Stopwatch.StartNew();
        var test = new SignInTest { At = Now, By = p.By };
        try
        {
            var result = await TestClient(p.Issuer, p.ClientId, p.ProtectedKey, p.RedirectUri).CompleteSignInAsync(query, p.Request, ct);
            test.Ok = true;
            test.Acr = result.Acr;
            test.Claims = result.Claims.Select(kv => kv.Key).Where(k => k != "sub").OrderBy(k => k, StringComparer.Ordinal).ToList();
            test.Detail = "A real sign-in completed. The ID token and the details passed every check.";
        }
        catch (FaydaConnectException ex) { test.Detail = $"{ex.Error}: {ex.Description}"; }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { test.Detail = $"Couldn't reach Fayda: {ex.Message}"; }
        test.Milliseconds = (int)watch.ElapsedMilliseconds;

        _store.Write(d =>
        {
            var e = Environments(d).First(x => x.Id == id);
            e.LastSignInTest = test;
            _audit.Record(d, null, "integration.signin_test", $"{e.Name}: real sign-in test by {p.By} {(test.Ok ? "passed" : "failed")}. {(test.Ok ? $"Returned: {string.Join(", ", test.Claims)}." : test.Detail)}", id, test.Ok, p.By);
        });
        return test;
    }

    private FaydaConnectClient TestClient(string issuer, string clientId, string protectedKey, string redirect) => new(new FaydaConnectOptions
    {
        Authority = issuer,
        ClientId = clientId,
        RedirectUri = redirect,
        SigningKey = RsaJwk.Parse(_testKeys.Unprotect(protectedKey)),
        Claims = new List<string> { "name" },
        AcrValues = "mosip:idp:acr:generated-code",
    }, _http.CreateClient(SafeHttp.ClientName), _time);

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
