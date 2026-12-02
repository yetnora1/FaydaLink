using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.DataProtection;
using ReadyLink.Connector;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Services;

namespace ReadyLink.Portal.Simulator;

public sealed class AuthTransaction
{
    public required string Id { get; init; }
    public required ClientSnapshot Client { get; init; }
    public required string RedirectUri { get; init; }
    public required string State { get; init; }
    public required string Nonce { get; init; }
    public required string CodeChallenge { get; init; }
    public required List<string> Claims { get; init; }
    public required HashSet<string> Essential { get; init; }
    public required List<string> Acrs { get; init; }
    public required DateTimeOffset Expires { get; init; }
    public TestIdentity? Identity { get; set; }
    public string? Acr { get; set; }
    public DateTimeOffset? AuthTime { get; set; }
}

internal sealed class AuthCode
{
    public required string ClientId { get; init; }
    public required string RedirectUri { get; init; }
    public required string CodeChallenge { get; init; }
    public required string Nonce { get; init; }
    public required TestIdentity Identity { get; init; }
    public required List<string> Granted { get; init; }
    public required string Acr { get; init; }
    public required DateTimeOffset AuthTime { get; init; }
    public required DateTimeOffset Expires { get; init; }
    public bool Used { get; set; }
    public List<string> IssuedTokens { get; } = new();
}

internal sealed record AccessGrant(string ClientId, TestIdentity Identity, List<string> Granted, DateTimeOffset Expires);

public abstract record AuthorizeOutcome;
public sealed record ShowSignIn(AuthTransaction Txn) : AuthorizeOutcome;
public sealed record ShowError(string Title, string Message) : AuthorizeOutcome;
public sealed record RedirectTo(string Url) : AuthorizeOutcome;

public sealed record TokenOutcome(int Status, JsonObject Body);
public sealed record UserinfoOutcome(int Status, string Body, string ContentType);

/// <summary>
/// A test sign-in service that behaves like eSignet: authorization code flow with PKCE (S256), private_key_jwt client
/// authentication, RS256-signed ID tokens and signed (optionally encrypted) user info. Test people only.
/// Every step is reported to the institution's connection test, with a plain-language fix when it fails.
/// </summary>
public sealed class SimulatorService
{
    public static readonly TimeSpan SignInWindow = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan TokenLifetime = TimeSpan.FromHours(1);
    public static readonly TimeSpan ClockSkew = TimeSpan.FromSeconds(5);
    public static readonly TimeSpan MaxAssertionLifetime = TimeSpan.FromMinutes(10);

    public static readonly Dictionary<string, string[]> ScopeClaims = new()
    {
        ["profile"] = new[] { "name", "gender", "birthdate", "picture" },
        ["email"] = new[] { "email" },
        ["phone"] = new[] { "phone_number" },
        ["address"] = new[] { "address" },
    };

    private readonly ConcurrentDictionary<string, AuthTransaction> _txns = new();
    private readonly ConcurrentDictionary<string, AuthCode> _codes = new();
    private readonly ConcurrentDictionary<string, AccessGrant> _tokens = new();
    private readonly ConcurrentDictionary<string, DateTimeOffset> _seenJti = new();
    private readonly Store _store;
    private readonly OnboardingService _onboarding;
    private readonly TimeProvider _time;
    private readonly IDataProtectionProvider _protection;
    private readonly Lazy<RsaJwk> _signingKey;
    private DateTimeOffset _lastSweep;

    public SimulatorService(Store store, OnboardingService onboarding, TimeProvider time, IDataProtectionProvider protection)
    {
        _store = store;
        _onboarding = onboarding;
        _time = time;
        _protection = protection;
        _signingKey = new Lazy<RsaJwk>(LoadOrCreateKey);
    }

    private DateTimeOffset Now => _time.GetUtcNow();

    public RsaJwk SigningKey => _signingKey.Value;

    // ---------------------------------------------------------------- discovery

    public JsonObject Discovery(string issuer) => new()
    {
        ["issuer"] = issuer,
        ["authorization_endpoint"] = issuer + "/authorize",
        ["token_endpoint"] = issuer + "/token",
        ["userinfo_endpoint"] = issuer + "/userinfo",
        ["jwks_uri"] = issuer + "/jwks",
        ["response_types_supported"] = new JsonArray("code"),
        ["grant_types_supported"] = new JsonArray("authorization_code"),
        ["subject_types_supported"] = new JsonArray("pairwise"),
        ["scopes_supported"] = new JsonArray("openid", "profile", "email", "phone", "address"),
        ["claims_supported"] = new JsonArray(Catalog.Claims.Select(c => (JsonNode)c.Key).Prepend("sub").ToArray()),
        ["claims_parameter_supported"] = true,
        ["acr_values_supported"] = new JsonArray(Catalog.AuthMethods.Select(m => (JsonNode)m.Acr).ToArray()),
        ["code_challenge_methods_supported"] = new JsonArray("S256"),
        ["token_endpoint_auth_methods_supported"] = new JsonArray("private_key_jwt"),
        ["token_endpoint_auth_signing_alg_values_supported"] = new JsonArray("RS256"),
        ["id_token_signing_alg_values_supported"] = new JsonArray("RS256"),
        ["userinfo_signing_alg_values_supported"] = new JsonArray("RS256"),
        ["userinfo_encryption_alg_values_supported"] = new JsonArray(Jwe.Alg),
        ["userinfo_encryption_enc_values_supported"] = new JsonArray(Jwe.Enc),
        ["display_values_supported"] = new JsonArray("page"),
        ["ui_locales_supported"] = new JsonArray("en", "am"),
    };

    public JsonObject Jwks() => new() { ["keys"] = new JsonArray(JsonNode.Parse(SigningKey.PublicOnly().ToJson())) };

    // ---------------------------------------------------------------- authorize

    public AuthorizeOutcome Authorize(IReadOnlyDictionary<string, string?> q)
    {
        Sweep();
        string? P(string k) => q.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v) ? v.Trim() : null;

        var clientId = P("client_id");
        var client = _onboarding.FindClient(clientId);
        if (client is null)
            return new ShowError("This app isn't registered",
                clientId is null
                    ? "The sign-in request has no client_id. Send the client ID from your onboarding page."
                    : "No test app has this client_id. Copy it from the 'Register your test app' step of your onboarding page.");

        var redirect = P("redirect_uri");
        if (redirect is null || !client.RedirectUris.Contains(redirect, StringComparer.Ordinal))
        {
            Report(client, "authorize", false, "invalid_redirect_uri",
                redirect is null ? "The sign-in request had no redirect_uri." : $"The return address {redirect} isn't registered.",
                $"Send one of your registered addresses exactly: {string.Join(", ", client.RedirectUris)}. Or add this one in 'Register your test app'.");
            return new ShowError("Return address not registered",
                "This app asked to send people back to an address it hasn't registered, so the sign-in stops here for safety.");
        }

        var state = P("state");
        AuthorizeOutcome Fail(string error, string description, string fix)
        {
            Report(client, "authorize", false, error, description, fix);
            return new RedirectTo(AppendQuery(redirect, new()
            {
                ["error"] = error, ["error_description"] = description, ["state"] = state,
            }));
        }

        if (P("response_type") != "code")
            return Fail("unsupported_response_type", "Only response_type=code is supported.", "Send response_type=code (the authorization code flow).");
        var scopes = (P("scope") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (!scopes.Contains("openid"))
            return Fail("invalid_request", "The scope must include openid.", "Send scope=openid plus any of profile, email, phone, address.");
        if (state is null)
            return Fail("invalid_request", "The request has no state.", "Send a random state per sign-in and check it when the person comes back.");
        var nonce = P("nonce");
        if (nonce is null)
            return Fail("invalid_request", "The request has no nonce.", "Send a random nonce per sign-in; the ID token carries it back so you can check it.");
        var challenge = P("code_challenge");
        if (challenge is null)
            return Fail("invalid_request", "PKCE is required but code_challenge is missing.", "Create a code verifier, send its SHA-256 as code_challenge with code_challenge_method=S256.");
        if (P("code_challenge_method") != "S256")
            return Fail("invalid_request", "Only code_challenge_method=S256 is supported.", "Send code_challenge_method=S256 (plain isn't allowed).");
        if (challenge.Length != 43 || !challenge.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
            return Fail("invalid_request", "The code_challenge isn't a base64url SHA-256 value.", "code_challenge = base64url(SHA-256(code_verifier)), without padding: 43 characters.");

        var requestedAcrs = (P("acr_values") ?? "").Split(' ', StringSplitOptions.RemoveEmptyEntries).ToList();
        var acrs = requestedAcrs.Count == 0 ? client.AllowedAcrs.ToList() : requestedAcrs.Where(client.AllowedAcrs.Contains).ToList();
        if (acrs.Count == 0)
            return Fail("invalid_request", $"acr_values asks for {string.Join(", ", requestedAcrs)}, which your data request doesn't include.",
                $"Use one of: {string.Join(", ", client.AllowedAcrs)}. To add a sign-in method, update 'Choose the data you need'.");

        var requested = new List<string>();
        var essential = new HashSet<string>();
        foreach (var s in scopes) if (ScopeClaims.TryGetValue(s, out var cs)) requested.AddRange(cs);
        if (P("claims") is { } claimsJson)
        {
            try
            {
                if (JsonNode.Parse(claimsJson)?["userinfo"] is JsonObject ui)
                    foreach (var (name, spec) in ui)
                    {
                        requested.Add(name);
                        if (spec is JsonObject o && o["essential"] is JsonValue e && e.TryGetValue<bool>(out var b) && b) essential.Add(name);
                    }
            }
            catch (JsonException)
            {
                return Fail("invalid_request", "The claims parameter isn't valid JSON.", "Send claims as JSON, e.g. {\"userinfo\":{\"name\":{\"essential\":true}}}, URL-encoded.");
            }
        }
        requested = requested.Distinct().Where(c => Catalog.Claims.Any(x => x.Key == c)).ToList();
        var dropped = requested.Where(c => !client.AllowedClaims.Contains(c)).ToList();
        var allowed = requested.Where(client.AllowedClaims.Contains).ToList();

        var txn = new AuthTransaction
        {
            Id = Base64Url.Encode(RandomNumberGenerator.GetBytes(24)),
            Client = client, RedirectUri = redirect, State = state, Nonce = nonce, CodeChallenge = challenge,
            Claims = allowed, Essential = essential.Where(allowed.Contains).ToHashSet(), Acrs = acrs,
            Expires = Now + SignInWindow,
        };
        _txns[txn.Id] = txn;

        var note = dropped.Count == 0 ? "" :
            $" Left out {string.Join(", ", dropped)} because your data request doesn't include {(dropped.Count == 1 ? "it" : "them")}.";
        Report(client, "authorize", true, null, "A sign-in request arrived with everything it needs." + note,
            dropped.Count == 0 ? null : "Ask only for details in your data request, or add them in 'Choose the data you need'.");
        return new ShowSignIn(txn);
    }

    public AuthTransaction? GetTransaction(string? id) =>
        id is not null && _txns.TryGetValue(id, out var t) && t.Expires > Now ? t : null;

    /// <summary>Checks the test person's credentials. Returns an error message, or null on success.</summary>
    public string? SignIn(AuthTransaction txn, string? identityId, string? method, string? otp, bool simulateFailure)
    {
        var person = TestIdentities.Find(identityId);
        if (person is null) return "Choose a test person to sign in as.";
        if (person.FailsSignIn)
        {
            Report(txn.Client, "signin", false, "auth_failed", "The test person's sign-in failed (this test record always fails).",
                "That's expected for 'Locked record'. Check your app handles a cancelled sign-in, then pick another person.");
            return "This record can't be used to sign in right now. Pick another test person, or return to the app to see how it handles a failed sign-in.";
        }
        if (method == "otp")
        {
            if (!txn.Acrs.Contains("mosip:idp:acr:generated-code")) return "This app didn't ask for sign-in by one-time code.";
            if ((otp ?? "").Trim() != TestIdentities.TestOtp) return $"That code isn't right. In the test service the code is always {TestIdentities.TestOtp}.";
            txn.Acr = "mosip:idp:acr:generated-code";
        }
        else if (method == "biometrics")
        {
            if (!txn.Acrs.Contains("mosip:idp:acr:biometrics")) return "This app didn't ask for fingerprint or face sign-in.";
            if (simulateFailure) return "The scan didn't match. Try again.";
            txn.Acr = "mosip:idp:acr:biometrics";
        }
        else return "Choose how to sign in.";

        txn.Identity = person;
        txn.AuthTime = Now;
        return null;
    }

    /// <summary>Finishes the sign-in after the consent screen and returns the URL to send the person back to.</summary>
    public string Consent(AuthTransaction txn, bool allow, IEnumerable<string> chosen)
    {
        _txns.TryRemove(txn.Id, out _);
        if (!allow || txn.Identity is null)
        {
            Report(txn.Client, "signin", false, "access_denied", "The test person cancelled, so your app received error=access_denied.",
                "That's expected when someone cancels. Check your app shows a friendly message, then try again and press Allow.");
            return AppendQuery(txn.RedirectUri, new()
            {
                ["error"] = "access_denied", ["error_description"] = "The person cancelled the sign-in.", ["state"] = txn.State,
            });
        }

        var granted = txn.Claims.Where(c => txn.Essential.Contains(c) || chosen.Contains(c)).ToList();
        var code = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        _codes[code] = new AuthCode
        {
            ClientId = txn.Client.ClientId, RedirectUri = txn.RedirectUri, CodeChallenge = txn.CodeChallenge, Nonce = txn.Nonce,
            Identity = txn.Identity, Granted = granted, Acr = txn.Acr!, AuthTime = txn.AuthTime!.Value, Expires = Now + CodeLifetime,
        };
        var how = txn.Acr == "mosip:idp:acr:biometrics" ? "fingerprint" : "a one-time code";
        Report(txn.Client, "signin", true, null,
            $"Test person signed in with {how} and agreed to share {granted.Count} detail{(granted.Count == 1 ? "" : "s")}. Your app received a code.");
        return AppendQuery(txn.RedirectUri, new() { ["code"] = code, ["state"] = txn.State });
    }

    // ---------------------------------------------------------------- token

    public TokenOutcome Token(IReadOnlyDictionary<string, string?> form, string issuer)
    {
        Sweep();
        string? F(string k) => form.TryGetValue(k, out var v) && !string.IsNullOrWhiteSpace(v) ? v.Trim() : null;
        var tokenEndpoint = issuer + "/token";

        var assertion = F("client_assertion");
        JwsToken? jws = null;
        if (assertion is not null) { try { jws = Jws.Decode(assertion); } catch (FormatException) { } }
        var clientId = F("client_id") ?? jws?.GetString("iss");
        var client = _onboarding.FindClient(clientId);

        TokenOutcome Error(int status, string error, string description, string fix)
        {
            if (client is not null) Report(client, "token", false, error, description, fix);
            return new TokenOutcome(status, new JsonObject { ["error"] = error, ["error_description"] = description });
        }

        if (F("grant_type") != "authorization_code")
            return Error(400, "unsupported_grant_type", "Only grant_type=authorization_code is supported.", "Send grant_type=authorization_code.");
        if (client is null)
            return Error(401, "invalid_client", "No test app has this client_id.", "Send the client ID from your onboarding page as client_id.");
        if (F("client_assertion_type") != FaydaConnectClient.AssertionType || assertion is null)
            return Error(401, "invalid_client", "The request has no signed client assertion. Client secrets aren't supported.",
                $"Send client_assertion_type={FaydaConnectClient.AssertionType} and a client_assertion JWT signed with your private key.");
        if (jws is null)
            return Error(401, "invalid_client", "The client assertion isn't a valid signed JWT.", "Build it as header.payload.signature, each part base64url-encoded, signed with RS256.");
        if (jws.Alg != "RS256")
            return Error(401, "invalid_client", $"The client assertion is signed with {jws.Alg ?? "no algorithm"}; only RS256 is accepted.", "Sign the assertion with RS256 (RSA with SHA-256).");

        using (var rsa = client.PublicJwk.ToRsa())
        {
            if (!Jws.Verify(jws, rsa))
            {
                var kidHint = jws.Kid is not null && jws.Kid != client.PublicJwk.Kid
                    ? $" Its kid ({jws.Kid}) isn't your registered key ({client.PublicJwk.Kid})." : "";
                return Error(401, "invalid_client", "Your signed client assertion's signature didn't match the public key you registered." + kidHint,
                    "Sign the assertion with the private key that pairs with the public key in 'Set up your keys'. If you made a new key pair, upload its public key.");
            }
        }

        if (jws.GetString("iss") != client.ClientId || jws.GetString("sub") != client.ClientId)
            return Error(401, "invalid_client", "The assertion's iss and sub must both be your client ID.", $"Set iss and sub to {client.ClientId}.");
        var aud = jws.Payload["aud"];
        var audOk = aud switch
        {
            JsonArray arr => arr.Any(a => a?.GetValue<string>() == tokenEndpoint),
            JsonValue v => v.GetValue<string>() == tokenEndpoint,
            _ => false,
        };
        if (!audOk)
            return Error(401, "invalid_client", "The assertion's aud isn't this token endpoint.", $"Set aud to {tokenEndpoint} (the token_endpoint from discovery).");
        var now = Now;
        var exp = jws.GetLong("exp");
        var iat = jws.GetLong("iat");
        if (exp is null)
            return Error(401, "invalid_client", "The assertion has no exp (expiry time).", "Set exp to a Unix time 1-2 minutes ahead.");
        if (DateTimeOffset.FromUnixTimeSeconds(exp.Value) + ClockSkew < now)
            return Error(401, "invalid_client", "The client assertion has expired.", "Create a fresh assertion for every request, and check your server clock is correct (use NTP).");
        if (iat is not null && DateTimeOffset.FromUnixTimeSeconds(iat.Value) - ClockSkew > now)
            return Error(401, "invalid_client", "The client assertion's iat is in the future.", "Check your server clock is correct (use NTP).");
        if (iat is not null && DateTimeOffset.FromUnixTimeSeconds(exp.Value) - DateTimeOffset.FromUnixTimeSeconds(iat.Value) > MaxAssertionLifetime)
            return Error(401, "invalid_client", "The client assertion lives longer than 10 minutes.", "Keep exp within a couple of minutes of iat.");
        var jti = jws.GetString("jti");
        if (string.IsNullOrEmpty(jti))
            return Error(401, "invalid_client", "The assertion has no jti.", "Put a fresh random value in jti for every request.");
        if (!_seenJti.TryAdd(client.ClientId + "|" + jti, DateTimeOffset.FromUnixTimeSeconds(exp.Value) + ClockSkew))
            return Error(401, "invalid_client", "This client assertion was already used (same jti).", "Create a new assertion with a new random jti for every request.");

        var code = F("code");
        if (code is null || !_codes.TryGetValue(code, out var grant))
            return Error(400, "invalid_grant", "The code isn't valid. It may have expired or been mistyped.", "Exchange the code straight away; codes last 5 minutes.");
        lock (grant)
        {
            if (grant.Used)
            {
                foreach (var t in grant.IssuedTokens) _tokens.TryRemove(t, out _);
                return Error(400, "invalid_grant", "This code was already used. Tokens from it have been revoked.", "Exchange each code once. Start a fresh sign-in to retry.");
            }
            grant.Used = true;
        }
        if (grant.Expires < now)
            return Error(400, "invalid_grant", "The code has expired.", "Exchange the code as soon as the person comes back; codes last 5 minutes.");
        if (grant.ClientId != client.ClientId)
            return Error(400, "invalid_grant", "This code was issued to a different app.", "Use the code with the same client ID that started the sign-in.");
        if (F("redirect_uri") != grant.RedirectUri)
            return Error(400, "invalid_grant", "redirect_uri doesn't match the one used to start the sign-in.", $"Send exactly {grant.RedirectUri}.");
        var verifier = F("code_verifier");
        if (!Pkce.IsValidVerifier(verifier))
            return Error(400, "invalid_grant", "code_verifier is missing or malformed.", "Send the code verifier you created for this sign-in (43-128 characters).");
        if (!Pkce.Matches(verifier!, grant.CodeChallenge))
            return Error(400, "invalid_grant", "The PKCE check failed: code_verifier doesn't match code_challenge.", "Send the verifier from the same sign-in; code_challenge must be base64url(SHA-256(verifier)).");

        var accessToken = Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
        grant.IssuedTokens.Add(accessToken);
        _tokens[accessToken] = new AccessGrant(client.ClientId, grant.Identity, grant.Granted, now + TokenLifetime);

        var idToken = new JsonObject
        {
            ["iss"] = issuer,
            ["sub"] = Subject(client.ClientId, grant.Identity),
            ["aud"] = client.ClientId,
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = (now + TokenLifetime).ToUnixTimeSeconds(),
            ["auth_time"] = grant.AuthTime.ToUnixTimeSeconds(),
            ["nonce"] = grant.Nonce,
            ["acr"] = grant.Acr,
        };
        string signed;
        using (var key = SigningKey.ToRsa()) signed = Jws.Sign(idToken, key, SigningKey.Kid);

        Report(client, "token", true, null, "Code exchanged; your signed client assertion and PKCE checked out.");
        return new TokenOutcome(200, new JsonObject
        {
            ["access_token"] = accessToken,
            ["token_type"] = "Bearer",
            ["expires_in"] = (int)TokenLifetime.TotalSeconds,
            ["id_token"] = signed,
        });
    }

    // ---------------------------------------------------------------- userinfo

    public UserinfoOutcome Userinfo(string? authorization)
    {
        var token = authorization is not null && authorization.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
            ? authorization["Bearer ".Length..].Trim() : null;
        if (token is null || !_tokens.TryGetValue(token, out var grant))
            return new UserinfoOutcome(401, """{"error":"invalid_token","error_description":"Send a valid access token as 'Authorization: Bearer <token>'."}""", "application/json");
        var client = _onboarding.FindClient(grant.ClientId);
        if (grant.Expires < Now)
        {
            _tokens.TryRemove(token, out _);
            if (client is not null)
                Report(client, "userinfo", false, "invalid_token", "The access token has expired.", "Access tokens last one hour. Start a new sign-in for fresh details.");
            return new UserinfoOutcome(401, """{"error":"invalid_token","error_description":"The access token has expired."}""", "application/json");
        }

        var claims = new JsonObject { ["sub"] = Subject(grant.ClientId, grant.Identity) };
        foreach (var c in grant.Granted) claims[c] = grant.Identity.Claim(c);
        string body;
        using (var key = SigningKey.ToRsa()) body = Jws.Sign(claims, key, SigningKey.Kid);
        var encrypted = client?.EncryptionJwk is not null;
        if (encrypted)
        {
            using var enc = client!.EncryptionJwk!.ToRsa();
            body = Jwe.Encrypt(body, enc, client.EncryptionJwk.Kid);
        }
        if (client is not null)
            Report(client, "userinfo", true, null,
                $"Sent {grant.Granted.Count} signed detail{(grant.Granted.Count == 1 ? "" : "s")}{(encrypted ? ", encrypted to your key" : "")}: {string.Join(", ", grant.Granted)}.");
        return new UserinfoOutcome(200, body, "application/jwt");
    }

    // ---------------------------------------------------------------- helpers

    public static string Subject(string clientId, TestIdentity person) =>
        Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(clientId + "|" + person.Id)))[..32];

    private void Report(ClientSnapshot client, string step, bool ok, string? code, string message, string? fix = null) =>
        _onboarding.RecordTestEvent(client.ClientId, new TestEvent { Step = step, Ok = ok, Code = code, Message = message, Fix = fix });

    internal static string AppendQuery(string url, Dictionary<string, string?> values)
    {
        var parts = values.Where(kv => kv.Value is not null)
            .Select(kv => $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value!)}");
        return url + (url.Contains('?') ? "&" : "?") + string.Join("&", parts);
    }

    /// <summary>The signing key is stored encrypted with ASP.NET Core Data Protection, never as plain JSON.</summary>
    private RsaJwk LoadOrCreateKey()
    {
        var protector = _protection.CreateProtector("ReadyLink.Simulator.SigningKey.v1");
        var existing = _store.Read(d => d.SimulatorSigningKey);
        if (existing is not null)
        {
            try { return RsaJwk.Parse(protector.Unprotect(existing)); }
            catch (CryptographicException) { /* the data-protection keys changed; make a new signing key */ }
        }
        var key = RsaJwk.Generate();
        _store.Write(d => { d.SimulatorSigningKey = protector.Protect(key.ToJson()); });
        return key;
    }

    private void Sweep()
    {
        var now = Now;
        if (now - _lastSweep < TimeSpan.FromMinutes(1)) return;
        _lastSweep = now;
        foreach (var (k, v) in _txns) if (v.Expires < now) _txns.TryRemove(k, out _);
        foreach (var (k, v) in _codes) if (v.Expires < now - TimeSpan.FromMinutes(5)) _codes.TryRemove(k, out _);
        foreach (var (k, v) in _tokens) if (v.Expires < now) _tokens.TryRemove(k, out _);
        foreach (var (k, v) in _seenJti) if (v < now) _seenJti.TryRemove(k, out _);
    }
}
