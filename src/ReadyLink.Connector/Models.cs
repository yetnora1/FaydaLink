using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace ReadyLink.Connector;

/// <summary>What you keep between sending someone to sign in and handling their return (e.g. in a server-side session).</summary>
public sealed record SignInRequest(
    [property: JsonPropertyName("url")] string AuthorizationUrl,
    [property: JsonPropertyName("state")] string State,
    [property: JsonPropertyName("nonce")] string Nonce,
    [property: JsonPropertyName("codeVerifier")] string CodeVerifier,
    [property: JsonPropertyName("createdAt")] DateTimeOffset CreatedAt);

/// <summary>The verified result of a completed sign-in.</summary>
public sealed class SignInResult
{
    /// <summary>The person's identifier for your app (stable per app, not their ID number).</summary>
    public required string Subject { get; init; }

    /// <summary>Verified user details from the user-info endpoint.</summary>
    public required JsonObject Claims { get; init; }

    public required JsonObject IdTokenClaims { get; init; }
    public required string AccessToken { get; init; }
    public string? Acr { get; init; }

    /// <summary>
    /// A detail as text. Falls back to a language-tagged version ("name#en") when the plain one is absent;
    /// pass <paramref name="locale"/> to prefer a language.
    /// </summary>
    public string? GetClaim(string name, string? locale = null)
    {
        var node = (locale is null ? null : Claims[$"{name}#{locale}"])
                   ?? Claims[name]
                   ?? Claims.FirstOrDefault(kv => kv.Key.StartsWith(name + "#", StringComparison.Ordinal)).Value;
        return node switch
        {
            JsonValue v when v.TryGetValue<string>(out var s) => s,
            JsonNode n => n.ToJsonString(),
            null => null,
        };
    }
}

/// <summary>Endpoints read from the provider's discovery document.</summary>
public sealed class ProviderMetadata
{
    [JsonPropertyName("issuer")] public string Issuer { get; set; } = "";
    [JsonPropertyName("authorization_endpoint")] public string AuthorizationEndpoint { get; set; } = "";
    [JsonPropertyName("token_endpoint")] public string TokenEndpoint { get; set; } = "";
    [JsonPropertyName("userinfo_endpoint")] public string UserinfoEndpoint { get; set; } = "";
    [JsonPropertyName("jwks_uri")] public string JwksUri { get; set; } = "";
    [JsonPropertyName("acr_values_supported")] public List<string>? AcrValuesSupported { get; set; }
    [JsonPropertyName("claims_supported")] public List<string>? ClaimsSupported { get; set; }
    [JsonPropertyName("token_endpoint_auth_methods_supported")] public List<string>? TokenEndpointAuthMethodsSupported { get; set; }
    [JsonPropertyName("token_endpoint_auth_signing_alg_values_supported")] public List<string>? TokenEndpointAuthSigningAlgsSupported { get; set; }
    [JsonPropertyName("code_challenge_methods_supported")] public List<string>? CodeChallengeMethodsSupported { get; set; }
    [JsonPropertyName("userinfo_encryption_enc_values_supported")] public List<string>? UserinfoEncryptionEncSupported { get; set; }
    [JsonPropertyName("claims_locales_supported")] public List<string>? ClaimsLocalesSupported { get; set; }
}

/// <summary>One result of <see cref="FaydaConnectClient.CheckAsync"/>: what was checked, whether it passed, and why.</summary>
public sealed record ConnectionCheck(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("ok")] bool Ok,
    [property: JsonPropertyName("detail")] string Detail);

/// <summary>A failure with the provider's error code, a description, and a plain-language hint for fixing it.</summary>
public sealed class FaydaConnectException : Exception
{
    public FaydaConnectException(string error, string description, string? hint = null, Exception? inner = null)
        : base(hint is null ? $"{error}: {description}" : $"{error}: {description} {hint}", inner)
    {
        Error = error;
        Description = description;
        Hint = hint;
    }

    public string Error { get; }
    public string Description { get; }
    public string? Hint { get; }
}
