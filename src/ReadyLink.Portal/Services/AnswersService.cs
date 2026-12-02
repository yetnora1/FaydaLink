using ReadyLink.Portal.Domain;

namespace ReadyLink.Portal.Services;

public sealed record Article(string Id, string Title, StageKey? Stage, string[] Tags, string[] Body);
public sealed record ErrorHelp(string Code, string Meaning, string Fix, string? ArticleId);

/// <summary>
/// Answers in one place: short articles written from the questions institutions ask, a search over them,
/// and an explainer for the error codes the sign-in service returns.
/// </summary>
public sealed class AnswersService
{
    private static readonly HashSet<string> StopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "a", "an", "and", "are", "can", "do", "does", "for", "how", "i", "in", "is", "it", "of", "on", "or", "our",
        "the", "to", "we", "what", "when", "where", "which", "why", "with", "you", "your", "my", "be", "this", "that",
    };

    public IReadOnlyList<Article> Articles { get; } = new[]
    {
        new Article("overview", "What does connecting to Fayda involve?", null,
            new[] { "start", "steps", "process", "overview", "timeline", "days" },
            new[]
            {
                "There are two tracks, and you can work on both at once. Paperwork: send your documents and choose the data you need. Technical: create your keys, register a test app and run a test sign-in.",
                "Your developers don't have to wait for the paperwork. They can build and test against the test sign-in service from day one.",
                "When both tracks are done, ask for a go-live review. The onboarding team checks everything once and switches on production access.",
            }),
        new Article("documents", "Which documents do we need?", StageKey.Documents,
            new[] { "documents", "licence", "license", "registration", "agreement", "upload", "pdf", "stamp" },
            new[]
            {
                "Your registration certificate with your registration number and TIN, your NBE licence if you're a financial institution (government agencies send the legislation that sets them up instead), and FaydaVerse's Relying Party Agreement, signed.",
                "Upload each as a PDF, PNG or JPG under 10 MB. Scan every page of the agreement, including the signature page, into one file.",
                "FaydaVerse doesn't publish its full document list, so confirm it with the onboarding team.",
            }),
        new Article("data-access", "Which details can we ask for?", StageKey.DataAccess,
            new[] { "claims", "data", "details", "name", "birthdate", "photo", "picture", "approval", "policy", "kyc" },
            new[]
            {
                "Ask only for what your service needs: the law requires data minimisation. Name, date of birth, gender, phone number, email, nationality and address are standard identity details.",
                "Licensed banks, microfinance institutions, insurers, payment companies and telecoms are approved straight away when they ask only for standard details and one-time-code sign-in.",
                "A person reviews requests for the photo or the ID number, fingerprint or face sign-in, and requests from organisations without a licence. You'll see why before you send it.",
            }),
        new Article("keys", "How do we create our signing keys?", StageKey.Keys,
            new[] { "keys", "key", "jwk", "pem", "rsa", "generate", "private", "public", "certificate" },
            new[]
            {
                "Your app proves it's really you by signing a short message with a private key. Fayda checks the signature with your public key.",
                "Use 'Create keys here': your browser makes a 2048-bit RSA key pair, and the private key never leaves your computer. Save it somewhere safe, such as your secret store, and send us only the public key.",
                "Already have keys? Paste the public key as a JWK or PEM, or upload your certificate. Never send us a private key.",
                "Fayda partner certificates are RSA-2048 and valid for a year. Renewing with a new key pair stops old signatures working, so update your app on the same day.",
            }),
        new Article("key-mismatch", "Our certificate and key don't match", StageKey.Keys,
            new[] { "certificate", "mismatch", "match", "modulus", "different", "key" },
            new[]
            {
                "A certificate holds one public key. If it was made from a different key pair, signatures from your private key won't verify.",
                "Use 'Check my private key' in the keys step: it compares your private key and certificate on your computer, without uploading the private key.",
                "If they don't match, either find the private key the certificate was made from, or make a new certificate from your current key.",
            }),
        new Article("redirect", "What is a return address?", StageKey.AppSetup,
            new[] { "redirect", "redirect_uri", "return", "callback", "address", "url", "localhost", "https" },
            new[]
            {
                "After someone signs in, they're sent back to your app at a return address (redirect URI) with a one-time code.",
                "It must match one you registered exactly, character for character, including the path and any trailing slash.",
                "Test apps may use http://localhost. Production addresses must use https and be reachable from the internet. Wildcards and # fragments aren't allowed.",
            }),
        new Article("client-assertion", "What goes in the signed client assertion?", StageKey.Testing,
            new[] { "client_assertion", "assertion", "private_key_jwt", "aud", "audience", "jti", "iss", "sub", "token", "jwt" },
            new[]
            {
                "When you swap the code for tokens, you send a short JWT signed with your private key (RS256). This replaces a client secret.",
                "Set iss and sub to your client ID, aud to the token endpoint address from the discovery document, a fresh random jti every time, iat to now and exp a minute or two ahead (Fayda allows at most 5 minutes).",
                "Our connectors build this for you.",
            }),
        new Article("invalid-client", "We get invalid_client", StageKey.Testing,
            new[] { "invalid_client", "client", "signature", "assertion", "rejected", "401" },
            new[]
            {
                "The token endpoint couldn't confirm that the request came from your app.",
                "Check that the client ID is the one on your onboarding page, that you sign with the private key that pairs with the public key you registered, and that aud is the token endpoint address.",
                "Also check your server clock: an assertion that looks expired or from the future is rejected. The connection test shows exactly which check failed.",
            }),
        new Article("invalid-grant", "We get invalid_grant", StageKey.Testing,
            new[] { "invalid_grant", "grant", "code", "expired", "used", "pkce", "verifier", "code_verifier" },
            new[]
            {
                "The code couldn't be exchanged. Codes work once and expire quickly, so a retry or a slow step can cause this.",
                "Also check you send the same redirect_uri as in the sign-in request, and the code_verifier that matches the code_challenge you sent (PKCE, S256).",
                "Start a fresh sign-in each time; don't reuse a code.",
            }),
        new Article("code-lifetime", "How long do sign-in codes last?", StageKey.Testing,
            new[] { "code", "expire", "expiry", "lifetime", "minutes", "timeout", "token", "valid" },
            new[]
            {
                "In the test service a code lasts 5 minutes and works once. Access tokens last one hour and there are no refresh tokens: start a new sign-in when you need fresh details.",
                "Production values may differ; the onboarding team confirms them at go-live.",
            }),
        new Article("userinfo", "Why are user details a token and not plain JSON?", StageKey.Testing,
            new[] { "userinfo", "jwt", "jws", "jwe", "signed", "encrypted", "verify", "details", "claims" },
            new[]
            {
                "User details come back signed by Fayda, so you can prove they weren't changed. Check the signature with the keys from the jwks_uri in the discovery document.",
                "If you registered an encryption key, the signed details arrive encrypted (RSA-OAEP-256, with A128GCM on Fayda). Decrypt with your encryption private key first, then check the signature. Our connectors do both.",
            }),
        new Article("state-nonce", "What must we store during a sign-in?", StageKey.Testing,
            new[] { "state", "nonce", "session", "store", "pkce", "verifier", "csrf" },
            new[]
            {
                "Keep three random values per sign-in, on your server: state (protects against forged returns), nonce (ties the ID token to this sign-in) and the PKCE code verifier.",
                "Look the sign-in up by state when the person comes back, then discard it. Never reuse these values.",
            }),
        new Article("test-before-approval", "Can we test before our paperwork is approved?", null,
            new[] { "test", "sandbox", "before", "approval", "parallel", "wait", "start" },
            new[]
            {
                "Yes. The test sign-in service works as soon as you register a test app. It uses test people only, never real records.",
                "Production access opens after the go-live review, once your documents and data request are approved.",
            }),
        new Article("go-live", "What happens at the go-live review?", StageKey.GoLive,
            new[] { "go-live", "golive", "production", "review", "approval", "live", "security" },
            new[]
            {
                "The onboarding team checks that your documents and data request are approved and that your connection test passed, then reviews your production return addresses and security contact.",
                "When they approve, production access is switched on and you're live.",
            }),
        new Article("test-people", "Which test people can we sign in as?", StageKey.Testing,
            new[] { "test", "identity", "person", "people", "otp", "111111", "fingerprint", "biometric" },
            new[]
            {
                "The test sign-in page lists made-up people. Pick one, then use the one-time code 111111, or press 'Simulate a fingerprint' if your app asked for biometric sign-in.",
                "There's also a person whose sign-in fails, so you can check how your app handles errors.",
            }),
        new Article("data-rules", "What may we do with the details we receive?", null,
            new[] { "rules", "law", "privacy", "store", "keep", "log", "fan", "fin", "id number", "consent", "proclamation", "retention" },
            new[]
            {
                "Use them only for the purpose you were approved for, and keep only what you need. Ethiopia's Personal Data Protection Proclamation (No. 1321/2024) and Digital Identification Proclamation (No. 1284/2023) apply.",
                "Don't copy or store a person's ID number (FAN or FIN), and don't ask customers for printouts or photocopies of their Fayda ID.",
                "Don't log tokens, client assertions or the details themselves. The sub value is different for every app, so it can't be used to match a person across services.",
            }),
        new Article("banks-ethswitch", "We're a bank. Do we connect here or through EthSwitch?", null,
            new[] { "bank", "ethswitch", "verifayda", "account", "linking", "nbe", "kyc", "fan" },
            new[]
            {
                "For linking customer accounts to Fayda, the National Bank's December 2025 instruction moves banks to VeriFayda 2, run through EthSwitch.",
                "Use this path for signing people in to your apps and services with Fayda (eSignet). Many banks need both. The onboarding team confirms the right route for you.",
            }),
        new Article("consent-timeout", "The person's sign-in times out", StageKey.Testing,
            new[] { "timeout", "expired", "consent", "slow", "otp", "minutes", "session" },
            new[]
            {
                "Fayda's consent screen expires after about two minutes. Ask people to have their phone ready for the one-time code before they start.",
                "If it expires, start a fresh sign-in. Codes and state values can't be reused.",
            }),
        new Article("real-fayda", "How do we move from the test service to the real Fayda service?", StageKey.Testing,
            new[] { "real", "production", "sandbox", "esignet", "fayda", "live", "switch", "client", "authority", "issuer" },
            new[]
            {
                "Build and test against the test service first. When the onboarding team has checked a real Fayda environment, it appears as a tab next to the test service on your testing page.",
                "The team registers your app with Fayda using your public key, return addresses, details and sign-in methods. Your private key never leaves you. Fayda then issues a client ID, which shows up on the same tab.",
                "To switch, change two settings in your connector: the authority (the real Fayda address) and the client ID. Keep the same signing key. Everything else is read from Fayda's discovery document.",
                "Real sign-ins use real people's Fayda IDs, so test with your own staff, and only ask for the details you were approved for.",
            }),
    };

    private static readonly ErrorHelp[] Errors =
    {
        new("invalid_client", "The token endpoint couldn't confirm the request came from your app.",
            "Check the client ID, sign the client assertion with the private key matching your registered public key, and set aud to the token endpoint.", "invalid-client"),
        new("invalid_grant", "The code couldn't be exchanged: it was used already, it expired, or the redirect_uri or code_verifier didn't match.",
            "Start a fresh sign-in and exchange the code straight away with the same redirect_uri and the matching code_verifier.", "invalid-grant"),
        new("invalid_request", "A required parameter was missing or malformed.",
            "Compare your request with the quickstart: response_type=code, scope with openid, PKCE (S256), state and nonce.", "overview"),
        new("unsupported_grant_type", "The token endpoint only accepts grant_type=authorization_code.",
            "Send grant_type=authorization_code.", "client-assertion"),
        new("access_denied", "The person cancelled the sign-in or declined to share their details.",
            "Show a friendly message and let them try again.", null),
        new("invalid_token", "The access token was missing, expired or unknown.",
            "Send it as 'Authorization: Bearer <token>' right after the token exchange. Tokens last one hour.", "code-lifetime"),
        new("unauthorized_client", "Your app isn't allowed to do this yet.",
            "Check your onboarding status; production access opens after the go-live review.", "go-live"),
        new("invalid_redirect_uri", "The return address isn't one you registered.",
            "Register the exact address, character for character, or send one that's already registered.", "redirect"),
    };

    public Article? Get(string? id) => Articles.FirstOrDefault(a => a.Id == id);

    public ErrorHelp? ExplainError(string? code)
    {
        var c = (code ?? "").Trim().ToLowerInvariant();
        return Errors.FirstOrDefault(e => c.Contains(e.Code, StringComparison.Ordinal));
    }

    public IReadOnlyList<ErrorHelp> AllErrors => Errors;

    /// <summary>Simple ranked search: title words count most, then tags, then body text.</summary>
    public List<Article> Search(string? query, StageKey? stage = null, int take = 5)
    {
        var words = Tokens(query);
        if (words.Count == 0)
            return Articles.Where(a => stage is null || a.Stage == stage || a.Stage is null).Take(take).ToList();

        return Articles
            .Select(a =>
            {
                var title = Tokens(a.Title);
                var body = Tokens(string.Join(' ', a.Body));
                var tags = a.Tags.Select(t => t.ToLowerInvariant()).ToHashSet();
                double score = 0;
                foreach (var w in words)
                {
                    if (title.Any(t => t.StartsWith(w, StringComparison.Ordinal))) score += 3;
                    if (tags.Any(t => t.StartsWith(w, StringComparison.Ordinal) || w.StartsWith(t, StringComparison.Ordinal))) score += 2;
                    if (body.Any(t => t.StartsWith(w, StringComparison.Ordinal))) score += 1;
                }
                if (stage is not null && a.Stage == stage) score += 0.5;
                return (a, score);
            })
            .Where(x => x.score >= 2)
            .OrderByDescending(x => x.score)
            .Take(take)
            .Select(x => x.a)
            .ToList();
    }

    private static List<string> Tokens(string? text) =>
        (text ?? "").ToLowerInvariant()
            .Split(new[] { ' ', ',', '.', '?', '!', ':', ';', '(', ')', '"', '\'', '/', '\n', '\r', '\t' }, StringSplitOptions.RemoveEmptyEntries)
            .Where(w => w.Length > 1 && !StopWords.Contains(w))
            .Distinct()
            .ToList();
}
