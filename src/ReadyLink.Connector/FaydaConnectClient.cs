using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using ReadyLink.Connector.Jose;

namespace ReadyLink.Connector;

/// <summary>
/// Drop-in client for OpenID Connect sign-in with an eSignet-style provider such as Fayda:
/// authorization code flow with PKCE (S256), private_key_jwt client authentication,
/// signed ID tokens and signed (optionally encrypted) user info.
/// Part of ReadyLink. Independent prototype for KAMA FaydaVerse 02. Not affiliated with Fayda or the National ID Program. Not an official Fayda SDK.
/// </summary>
public sealed class FaydaConnectClient
{
    public const string AssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

    private readonly FaydaConnectOptions _options;
    private readonly HttpClient _http;
    private readonly TimeProvider _time;
    private ProviderMetadata? _metadata;
    private JsonArray? _jwks;

    public FaydaConnectClient(FaydaConnectOptions options, HttpClient http, TimeProvider? time = null)
    {
        options.Validate();
        _options = options;
        _http = http;
        _time = time ?? TimeProvider.System;
    }

    public FaydaConnectOptions Options => _options;

    /// <summary>Reads (and caches) the provider's discovery document.</summary>
    public async Task<ProviderMetadata> GetMetadataAsync(CancellationToken ct = default)
    {
        if (_metadata is not null) return _metadata;
        var url = _options.Authority.TrimEnd('/') + "/.well-known/openid-configuration";
        HttpResponseMessage res;
        try { res = await _http.GetAsync(url, ct); }
        catch (HttpRequestException ex)
        {
            throw new FaydaConnectException("discovery_unreachable", $"Could not reach {url}.",
                "Check the Authority setting and that your server can reach the sign-in service.", ex);
        }
        if (!res.IsSuccessStatusCode)
            throw new FaydaConnectException("discovery_failed", $"{url} answered {(int)res.StatusCode}.",
                "Check the Authority setting: it should be the issuer URL, without /.well-known at the end.");
        var md = await res.Content.ReadFromJsonAsync<ProviderMetadata>(cancellationToken: ct)
            ?? throw new FaydaConnectException("discovery_failed", "The discovery document was empty.");
        if (!string.Equals(md.Issuer.TrimEnd('/'), _options.Authority.TrimEnd('/'), StringComparison.Ordinal))
            throw new FaydaConnectException("issuer_mismatch",
                $"The discovery document names issuer {md.Issuer}, not {_options.Authority}.",
                "Set Authority to exactly the issuer value from the discovery document.");
        return _metadata = md;
    }

    /// <summary>
    /// Starts a sign-in. Redirect the person to <see cref="SignInRequest.AuthorizationUrl"/> and keep the
    /// rest of the request server-side until they come back.
    /// </summary>
    public async Task<SignInRequest> BeginSignInAsync(CancellationToken ct = default)
    {
        var md = await GetMetadataAsync(ct);
        var state = Base64Url.Encode(RandomNumberGenerator.GetBytes(16));
        var nonce = Base64Url.Encode(RandomNumberGenerator.GetBytes(16));
        var verifier = Pkce.CreateVerifier();

        var userinfo = new JsonObject();
        foreach (var c in _options.Claims.Distinct()) userinfo[c] = new JsonObject { ["essential"] = true };
        var claims = new JsonObject { ["userinfo"] = userinfo, ["id_token"] = new JsonObject() };

        var query = new List<KeyValuePair<string, string>>
        {
            new("response_type", "code"),
            new("client_id", _options.ClientId),
            new("redirect_uri", _options.RedirectUri),
            new("scope", _options.Scope),
            new("state", state),
            new("nonce", nonce),
            new("code_challenge", Pkce.Challenge(verifier)),
            new("code_challenge_method", "S256"),
            new("acr_values", _options.AcrValues),
            new("claims", claims.ToJsonString()),
            new("display", "page"),
            new("prompt", "consent"),
        };
        if (!string.IsNullOrWhiteSpace(_options.UiLocales)) query.Add(new("ui_locales", _options.UiLocales));
        if (!string.IsNullOrWhiteSpace(_options.ClaimsLocales)) query.Add(new("claims_locales", _options.ClaimsLocales));

        var url = md.AuthorizationEndpoint + (md.AuthorizationEndpoint.Contains('?') ? "&" : "?") +
                  string.Join("&", query.Select(kv => $"{Uri.EscapeDataString(kv.Key)}={Uri.EscapeDataString(kv.Value)}"));
        return new SignInRequest(url, state, nonce, verifier, _time.GetUtcNow());
    }

    /// <summary>
    /// Finishes a sign-in from the redirect's query string: checks state, exchanges the code,
    /// verifies the ID token and fetches verified user details.
    /// </summary>
    public async Task<SignInResult> CompleteSignInAsync(
        IReadOnlyDictionary<string, string?> callbackQuery, SignInRequest pending, CancellationToken ct = default)
    {
        if (callbackQuery.TryGetValue("error", out var err) && !string.IsNullOrEmpty(err))
        {
            callbackQuery.TryGetValue("error_description", out var desc);
            throw new FaydaConnectException(err, desc ?? "The sign-in did not complete.",
                err == "access_denied" ? "The person cancelled or declined consent. Offer them another try." : null);
        }
        callbackQuery.TryGetValue("state", out var state);
        if (string.IsNullOrEmpty(state) || !CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(state), System.Text.Encoding.ASCII.GetBytes(pending.State)))
            throw new FaydaConnectException("state_mismatch", "The state returned does not match the one sent.",
                "Look up the pending sign-in by the returned state, and never reuse one across people.");
        callbackQuery.TryGetValue("code", out var code);
        if (string.IsNullOrEmpty(code))
            throw new FaydaConnectException("missing_code", "The redirect carried no authorization code.");

        var md = await GetMetadataAsync(ct);
        var tokens = await ExchangeCodeAsync(md, code, pending.CodeVerifier, ct);

        var accessToken = tokens["access_token"]?.GetValue<string>()
            ?? throw new FaydaConnectException("invalid_response", "The token response had no access_token.");
        var idTokenRaw = tokens["id_token"]?.GetValue<string>()
            ?? throw new FaydaConnectException("invalid_response", "The token response had no id_token.");

        var idToken = await VerifySignedAsync(idTokenRaw, md, ct);
        CheckIdToken(idToken, md, pending.Nonce);

        var claims = await GetUserInfoAsync(md, accessToken, ct);
        var sub = idToken.GetString("sub")!;
        if (claims["sub"] is JsonValue s && s.GetValue<string>() != sub)
            throw new FaydaConnectException("subject_mismatch", "User info belongs to a different person than the ID token.");

        return new SignInResult
        {
            Subject = sub,
            Claims = claims,
            IdTokenClaims = idToken.Payload,
            AccessToken = accessToken,
            Acr = idToken.GetString("acr"),
        };
    }

    /// <summary>
    /// Checks the connection before going live: the discovery document, the provider's keys, what it supports,
    /// your signing key and your server's clock. Nothing is sent on anyone's behalf.
    /// </summary>
    public async Task<IReadOnlyList<ConnectionCheck>> CheckAsync(CancellationToken ct = default)
    {
        var checks = new List<ConnectionCheck>();
        void Add(string name, bool ok, string detail) => checks.Add(new ConnectionCheck(name, ok, detail));

        using (var key = _options.SigningKey!.ToRsa())
            Add("Signing key", _options.SigningKey.HasPrivateKey && key.KeySize >= 2048,
                $"{key.KeySize}-bit RSA private key, key ID {_options.SigningKey.Kid}.");

        ProviderMetadata md;
        DateTimeOffset? serverTime = null;
        try
        {
            var url = _options.Authority.TrimEnd('/') + "/.well-known/openid-configuration";
            using var res = await _http.GetAsync(url, ct);
            serverTime = res.Headers.Date;
            if (!res.IsSuccessStatusCode) throw new FaydaConnectException("discovery_failed", $"{url} answered {(int)res.StatusCode}.");
            md = await res.Content.ReadFromJsonAsync<ProviderMetadata>(cancellationToken: ct)
                 ?? throw new FaydaConnectException("discovery_failed", "The discovery document was empty.");
            if (!string.Equals(md.Issuer.TrimEnd('/'), _options.Authority.TrimEnd('/'), StringComparison.Ordinal))
                throw new FaydaConnectException("issuer_mismatch", $"The discovery document names issuer {md.Issuer}, not {_options.Authority}.");
            _metadata = md;
            Add("Discovery document", true, $"Read from {url}; issuer {md.Issuer}.");
        }
        catch (Exception ex) when (ex is FaydaConnectException or HttpRequestException or System.Text.Json.JsonException or TaskCanceledException)
        {
            Add("Discovery document", false, ex.Message);
            return checks;
        }

        var endpoints = new[] { md.AuthorizationEndpoint, md.TokenEndpoint, md.UserinfoEndpoint, md.JwksUri };
        Add("Secure endpoints", endpoints.All(e => Uri.TryCreate(e, UriKind.Absolute, out var u) && (u.Scheme == "https" || u.IsLoopback)),
            "Authorize, token, user-info and key addresses must use https.");
        Add("Client authentication", md.TokenEndpointAuthMethodsSupported?.Contains("private_key_jwt") == true
                                     && md.TokenEndpointAuthSigningAlgsSupported?.Contains("RS256") != false,
            "The provider must accept private_key_jwt signed with RS256.");
        Add("PKCE", md.CodeChallengeMethodsSupported?.Contains("S256") == true, "The provider must support code_challenge_method=S256.");

        var unsupportedClaims = md.ClaimsSupported is null ? new List<string>() : _options.Claims.Where(c => !md.ClaimsSupported.Contains(c)).ToList();
        Add("Requested details", unsupportedClaims.Count == 0,
            unsupportedClaims.Count == 0 ? $"All of {string.Join(", ", _options.Claims)} are offered." : $"Not offered: {string.Join(", ", unsupportedClaims)}.");
        var acrs = _options.AcrValues.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        Add("Sign-in methods", md.AcrValuesSupported is null || acrs.All(md.AcrValuesSupported.Contains),
            $"Asking for {string.Join(", ", acrs)}.");
        if (_options.EncryptionKey is not null)
        {
            var encs = md.UserinfoEncryptionEncSupported ?? new List<string>();
            Add("Encrypted details", encs.Count == 0 || encs.Any(Jwe.SupportedEncs.Contains),
                $"Provider offers {string.Join(", ", encs)}; this connector reads {string.Join(", ", Jwe.SupportedEncs)}.");
        }

        try
        {
            var jwks = await _http.GetFromJsonAsync<JsonObject>(md.JwksUri, ct);
            var count = (jwks?["keys"] as JsonArray)?.OfType<JsonObject>().Count(k => k["kty"]?.GetValue<string>() == "RSA") ?? 0;
            Add("Provider keys", count > 0, $"{count} RSA signing key(s) published at {md.JwksUri}.");
        }
        catch (Exception ex) when (ex is HttpRequestException or System.Text.Json.JsonException or TaskCanceledException)
        {
            Add("Provider keys", false, ex.Message);
        }

        if (serverTime is { } st)
        {
            var skew = Math.Abs((_time.GetUtcNow() - st).TotalSeconds);
            Add("Server clock", skew <= 30, $"Your clock differs from the provider's by about {skew:0} seconds. Keep it within 30 (use NTP).");
        }
        return checks;
    }

    /// <summary>Builds the signed JWT that proves your identity to the token endpoint (private_key_jwt).</summary>
    public string CreateClientAssertion(string audience)
    {
        var now = _time.GetUtcNow();
        var payload = new JsonObject
        {
            ["iss"] = _options.ClientId,
            ["sub"] = _options.ClientId,
            ["aud"] = audience,
            ["jti"] = Guid.NewGuid().ToString("N"),
            ["iat"] = now.ToUnixTimeSeconds(),
            ["exp"] = now.Add(_options.AssertionLifetime).ToUnixTimeSeconds(),
        };
        using var rsa = _options.SigningKey!.ToRsa();
        return Jws.Sign(payload, rsa, _options.SigningKey.Kid);
    }

    private async Task<JsonObject> ExchangeCodeAsync(ProviderMetadata md, string code, string verifier, CancellationToken ct)
    {
        var form = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["code"] = code,
            ["redirect_uri"] = _options.RedirectUri,
            ["client_id"] = _options.ClientId,
            ["client_assertion_type"] = AssertionType,
            ["client_assertion"] = CreateClientAssertion(md.TokenEndpoint),
            ["code_verifier"] = verifier,
        });
        var res = await _http.PostAsync(md.TokenEndpoint, form, ct);
        var body = await res.Content.ReadAsStringAsync(ct);
        JsonObject? json = null;
        try { json = JsonNode.Parse(body) as JsonObject; } catch (JsonException) { }
        if (!res.IsSuccessStatusCode || json is null)
        {
            var e = json?["error"]?.GetValue<string>() ?? "token_request_failed";
            var d = json?["error_description"]?.GetValue<string>() ?? $"The token endpoint answered {(int)res.StatusCode}.";
            throw new FaydaConnectException(e, d, HintFor(e));
        }
        return json;
    }

    private async Task<JsonObject> GetUserInfoAsync(ProviderMetadata md, string accessToken, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, md.UserinfoEndpoint);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        var res = await _http.SendAsync(req, ct);
        var body = (await res.Content.ReadAsStringAsync(ct)).Trim();
        if (!res.IsSuccessStatusCode)
            throw new FaydaConnectException("userinfo_failed", $"The user-info endpoint answered {(int)res.StatusCode}.",
                "Call it right after the token exchange, with the access token as a Bearer header.");

        if (Jwe.LooksLikeJwe(body))
        {
            if (_options.EncryptionKey is null)
                throw new FaydaConnectException("encryption_key_missing", "User info arrived encrypted.",
                    "Set EncryptionKey to the private key whose public half you registered for encryption.");
            using var rsa = _options.EncryptionKey.ToRsa();
            body = Jwe.Decrypt(body, rsa);
        }
        var token = await VerifySignedAsync(body, md, ct);
        return token.Payload;
    }

    private async Task<JwsToken> VerifySignedAsync(string compact, ProviderMetadata md, CancellationToken ct)
    {
        var token = Jws.Decode(compact);
        var key = await FindProviderKeyAsync(md, token.Kid, ct);
        using var rsa = key.ToRsa();
        if (!Jws.Verify(token, rsa))
            throw new FaydaConnectException("invalid_signature", "A token from the provider failed its signature check.",
                "Do not trust its contents. Check you are talking to the right Authority.");
        return token;
    }

    private async Task<RsaJwk> FindProviderKeyAsync(ProviderMetadata md, string? kid, CancellationToken ct)
    {
        for (var attempt = 0; attempt < 2; attempt++)
        {
            if (_jwks is null || attempt == 1)
            {
                var doc = await _http.GetFromJsonAsync<JsonObject>(md.JwksUri, ct);
                _jwks = doc?["keys"] as JsonArray ?? new JsonArray();
            }
            foreach (var k in _jwks.OfType<JsonObject>())
            {
                var jwk = k.Deserialize<RsaJwk>();
                if (jwk is not null && (kid is null || jwk.Kid == kid)) return jwk;
            }
        }
        throw new FaydaConnectException("unknown_key", $"The provider has no published key with id '{kid}'.",
            "The provider may have rotated keys; retry shortly.");
    }

    private void CheckIdToken(JwsToken idToken, ProviderMetadata md, string expectedNonce)
    {
        var now = _time.GetUtcNow().ToUnixTimeSeconds();
        var skew = (long)_options.ClockSkew.TotalSeconds;
        if (idToken.GetString("iss") != md.Issuer)
            throw new FaydaConnectException("invalid_id_token", "The ID token's issuer is not the expected provider.");
        var aud = idToken.Payload["aud"];
        var audOk = aud switch
        {
            JsonArray arr => arr.Any(a => a?.GetValue<string>() == _options.ClientId),
            JsonValue v => v.GetValue<string>() == _options.ClientId,
            _ => false,
        };
        if (!audOk) throw new FaydaConnectException("invalid_id_token", "The ID token was issued for another app.");
        if (idToken.GetLong("exp") is not { } exp || exp + skew < now)
            throw new FaydaConnectException("invalid_id_token", "The ID token has expired.",
                "Check that your server clock is correct (use NTP).");
        if (idToken.GetString("nonce") != expectedNonce)
            throw new FaydaConnectException("invalid_id_token", "The ID token's nonce does not match this sign-in.");
        if (string.IsNullOrEmpty(idToken.GetString("sub")))
            throw new FaydaConnectException("invalid_id_token", "The ID token has no subject.");
    }

    internal static string? HintFor(string error) => error switch
    {
        "invalid_client" => "Your signed client assertion was not accepted. Check that ClientId is right and that " +
                            "SigningKey is the private key matching the public key you registered.",
        "invalid_grant" => "The code was already used, expired, or was issued for a different redirect address or " +
                           "code verifier. Start a fresh sign-in.",
        "invalid_request" => "A required parameter is missing or malformed. Compare your request with the quickstart.",
        "unauthorized_client" => "Your app is not allowed to use this flow yet. Check your onboarding status.",
        _ => null,
    };
}
