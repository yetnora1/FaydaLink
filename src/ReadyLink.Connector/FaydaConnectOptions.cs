using ReadyLink.Connector.Jose;

namespace ReadyLink.Connector;

/// <summary>Settings for <see cref="FaydaConnectClient"/>. Values come from your onboarding page.</summary>
public sealed class FaydaConnectOptions
{
    /// <summary>The sign-in service's issuer URL. Discovery is read from {Authority}/.well-known/openid-configuration.</summary>
    public string Authority { get; set; } = "";

    /// <summary>Your client ID, issued when you register your app.</summary>
    public string ClientId { get; set; } = "";

    /// <summary>Where the sign-in service sends people back. Must match a registered address exactly.</summary>
    public string RedirectUri { get; set; } = "";

    /// <summary>Your private signing key. Load it with <see cref="RsaJwk.Parse"/> from a file or secret store.</summary>
    public RsaJwk? SigningKey { get; set; }

    /// <summary>Optional private key for decrypting user details, if your app was registered for encryption.</summary>
    public RsaJwk? EncryptionKey { get; set; }

    public string Scope { get; set; } = "openid profile";

    /// <summary>How people may sign in. One-time code by default; add "mosip:idp:acr:biometrics" for fingerprint or face.</summary>
    public string AcrValues { get; set; } = "mosip:idp:acr:generated-code";

    /// <summary>User details to request. Ask only for what you need.</summary>
    public IList<string> Claims { get; set; } = new List<string> { "name", "birthdate", "gender", "phone_number" };

    /// <summary>Languages of the user interface, e.g. "en" or "en am".</summary>
    public string? UiLocales { get; set; }

    /// <summary>Languages of the returned details, e.g. "en". With two or more, names come back tagged, like "name#en".</summary>
    public string? ClaimsLocales { get; set; }

    /// <summary>Allowed clock difference when checking token times.</summary>
    public TimeSpan ClockSkew { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Lifetime of the signed client assertion sent to the token endpoint.</summary>
    public TimeSpan AssertionLifetime { get; set; } = TimeSpan.FromMinutes(2);

    internal void Validate()
    {
        var missing = new List<string>();
        if (string.IsNullOrWhiteSpace(Authority)) missing.Add(nameof(Authority));
        if (string.IsNullOrWhiteSpace(ClientId)) missing.Add(nameof(ClientId));
        if (string.IsNullOrWhiteSpace(RedirectUri)) missing.Add(nameof(RedirectUri));
        if (SigningKey is null) missing.Add(nameof(SigningKey));
        if (missing.Count > 0)
            throw new FaydaConnectException("missing_settings",
                $"Missing settings: {string.Join(", ", missing)}.",
                "Copy the values from the 'Test your connection' step of your onboarding page.");
        if (!SigningKey!.HasPrivateKey)
            throw new FaydaConnectException("missing_private_key",
                "The signing key has no private part.",
                "Load your private key file here. The public key is the one you upload to the portal.");
    }
}
