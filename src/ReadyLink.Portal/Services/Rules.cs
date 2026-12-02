using System.Net.Mail;
using System.Security.Cryptography.X509Certificates;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Domain;

namespace ReadyLink.Portal.Services;

/// <summary>A problem the person can fix. Shown next to the field it names.</summary>
public sealed class PortalException : Exception
{
    public PortalException(int status, string message, string? field = null) : base(message)
    {
        Status = status;
        Field = field;
    }

    public int Status { get; }
    public string? Field { get; }

    public static PortalException Invalid(string message, string? field = null) => new(400, message, field);
    public static PortalException NotFound(string message) => new(404, message);
    public static PortalException Conflict(string message) => new(409, message);
}

public sealed record AccessPreview(bool AutoApproved, List<string> Reasons);

public sealed record KeyCheckResult(RsaJwk PublicJwk, string? CertificateSubject, DateTimeOffset? CertificateNotAfter);

/// <summary>The checks behind every form. Kept together so the rules are easy to read and change.</summary>
public static class Rules
{
    public static string Text(string? value, string field, string label, int min, int max)
    {
        var v = (value ?? "").Trim();
        if (v.Length == 0) throw PortalException.Invalid($"Please add {label}.", field);
        if (v.Length < min) throw PortalException.Invalid($"{Capitalise(label)} looks too short. Add a little more detail.", field);
        if (v.Length > max) throw PortalException.Invalid($"{Capitalise(label)} is too long. Keep it under {max} characters.", field);
        return v;
    }

    /// <summary>Optional text: empty becomes null; otherwise the length must fit.</summary>
    public static string? OptionalText(string? value, string field, int min, int max)
    {
        var v = (value ?? "").Trim();
        if (v.Length == 0) return null;
        if (v.Length < min) throw PortalException.Invalid("This looks too short.", field);
        if (v.Length > max) throw PortalException.Invalid($"Keep this under {max} characters.", field);
        return v;
    }

    /// <summary>An optional phone number: digits with an optional leading +, spaces or dashes; 9 to 15 digits.</summary>
    public static string? Phone(string? value, string field)
    {
        var v = (value ?? "").Trim();
        if (v.Length == 0) return null;
        var digits = v.Count(char.IsAsciiDigit);
        if (v.Length > 24 || digits is < 9 or > 15 || !v.All(c => char.IsAsciiDigit(c) || c is '+' or ' ' or '-') || v.IndexOf('+') > 0)
            throw PortalException.Invalid("Enter a phone number like +251 91 123 4567.", field);
        return v;
    }

    /// <summary>An optional website: a full https address.</summary>
    public static string? Website(string? value, string field)
    {
        var v = (value ?? "").Trim();
        if (v.Length == 0) return null;
        if (v.Length > 200 || !Uri.TryCreate(v, UriKind.Absolute, out var u) || u.Scheme != "https" || string.IsNullOrEmpty(u.Host))
            throw PortalException.Invalid("Enter the full address, starting with https://", field);
        return v;
    }

    public static string Email(string? value, string field, string label)
    {
        var v = (value ?? "").Trim();
        if (v.Length == 0) throw PortalException.Invalid($"Please add {label}.", field);
        if (v.Length > 200 || !MailAddress.TryCreate(v, out var addr) || addr.Address != v || !v.Contains('.'))
            throw PortalException.Invalid($"{Capitalise(label)} doesn't look like an email address.", field);
        return v;
    }

    public static string OneOf(string? value, IEnumerable<OptionInfo> options, string field, string label)
    {
        var v = (value ?? "").Trim();
        if (!options.Any(o => o.Key == v)) throw PortalException.Invalid($"Please choose {label}.", field);
        return v;
    }

    /// <summary>Which data-access requests can be approved without a person, and why others can't.</summary>
    public static AccessPreview PreviewAccess(string institutionType, IEnumerable<string> claims, IEnumerable<string> methods)
    {
        var reasons = new List<string>();
        foreach (var c in Catalog.Claims.Where(c => c.Sensitive && claims.Contains(c.Key)))
            reasons.Add(c.Key == "individual_id"
                ? "You asked for the ID number. Copying or storing it is restricted, so a person checks why you need it."
                : $"You asked for {c.Label.ToLowerInvariant()}, which a person must review.");
        foreach (var m in Catalog.AuthMethods.Where(m => m.Sensitive && methods.Contains(m.Key)))
            reasons.Add($"Sign-in by {m.Label.ToLowerInvariant()} needs a person to review it.");
        if (!Catalog.LicensedTypes.Contains(institutionType))
            reasons.Add("Organisations that aren't licensed by the National Bank of Ethiopia are reviewed by a person.");
        return new AccessPreview(reasons.Count == 0, reasons);
    }

    /// <summary>
    /// Checks a public key (JWK, base64 JWK, PEM or certificate) and, optionally, a certificate that must hold the same key.
    /// Private keys are refused: they must never leave the institution.
    /// </summary>
    public static KeyCheckResult CheckPublicKey(string? keyText, string? certificatePem, DateTimeOffset now)
    {
        if (string.IsNullOrWhiteSpace(keyText) && string.IsNullOrWhiteSpace(certificatePem))
            throw PortalException.Invalid("Paste your public key, or upload a certificate.", "publicKey");

        RsaJwk? jwk = null;
        if (!string.IsNullOrWhiteSpace(keyText))
        {
            if (keyText.Contains("PRIVATE KEY", StringComparison.Ordinal))
                throw PortalException.Invalid(
                    "This is a private key. Keep it secret and paste the public key instead. If you've shared it anywhere, create a new key pair.",
                    "publicKey");
            try { jwk = RsaJwk.Parse(keyText); }
            catch (Exception ex) when (ex is FormatException or System.Text.Json.JsonException or System.Security.Cryptography.CryptographicException or ArgumentException)
            {
                throw PortalException.Invalid($"We couldn't read this key. {ex.Message}", "publicKey");
            }
            if (jwk.HasPrivateKey)
                throw PortalException.Invalid(
                    "This is a private key. Keep it secret and paste the public key instead. If you've shared it anywhere, create a new key pair.",
                    "publicKey");
        }

        string? subject = null;
        DateTimeOffset? notAfter = null;
        if (!string.IsNullOrWhiteSpace(certificatePem))
        {
            X509Certificate2 cert;
            try { cert = X509Certificate2.CreateFromPem(certificatePem.Trim()); }
            catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or ArgumentException)
            {
                throw PortalException.Invalid("We couldn't read this certificate. Upload the PEM file that starts with -----BEGIN CERTIFICATE-----.", "certificate");
            }
            using (cert)
            {
                using var rsa = cert.GetRSAPublicKey();
                if (rsa is null) throw PortalException.Invalid("This certificate doesn't hold an RSA key. Fayda sign-in uses RSA keys.", "certificate");
                if (cert.NotAfter.ToUniversalTime() < now.UtcDateTime)
                    throw PortalException.Invalid($"This certificate expired on {cert.NotAfter:d MMM yyyy}. Ask your certificate authority for a new one.", "certificate");
                if (cert.NotBefore.ToUniversalTime() > now.UtcDateTime)
                    throw PortalException.Invalid($"This certificate isn't valid until {cert.NotBefore:d MMM yyyy}.", "certificate");
                var certKey = RsaJwk.FromRsa(rsa, includePrivate: false);
                if (jwk is null) jwk = certKey;
                else if (!jwk.SamePublicKey(certKey))
                    throw PortalException.Invalid(
                        "This certificate belongs to a different key. Upload the certificate made from the same key pair, or create a new certificate for this key.",
                        "certificate");
                subject = cert.Subject;
                notAfter = new DateTimeOffset(cert.NotAfter.ToUniversalTime());
            }
        }

        var bits = jwk!.KeySizeBits;
        if (bits < 2048) throw PortalException.Invalid($"This key is {bits} bits. Use a 2048-bit (or larger) RSA key.", "publicKey");
        if (bits > 4096) throw PortalException.Invalid($"This key is {bits} bits. Use a 2048, 3072 or 4096-bit RSA key.", "publicKey");
        if (jwk.E != "AQAB") throw PortalException.Invalid("Use the standard public exponent 65537 (\"AQAB\").", "publicKey");

        var clean = jwk.PublicOnly();
        clean.Use = "sig";
        clean.Alg = "RS256";
        clean.Kid = clean.ComputeThumbprint();
        return new KeyCheckResult(clean, subject, notAfter);
    }

    /// <summary>
    /// Redirect addresses must match exactly at sign-in, so they're checked strictly here.
    /// Test apps may use http://localhost; production addresses must use https.
    /// </summary>
    public static List<string> RedirectUris(IEnumerable<string>? values, bool production, string field = "redirectUris")
    {
        var list = (values ?? Array.Empty<string>()).Select(v => (v ?? "").Trim()).Where(v => v.Length > 0).ToList();
        if (list.Count == 0) throw PortalException.Invalid("Add at least one return address.", field);
        if (list.Count > 5) throw PortalException.Invalid("Use at most 5 return addresses.", field);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var v in list)
        {
            if (!seen.Add(v)) throw PortalException.Invalid($"{v} is listed twice.", field);
            if (v.Contains('*')) throw PortalException.Invalid($"{v}: wildcards aren't allowed. List each address in full.", field);
            if (!Uri.TryCreate(v, UriKind.Absolute, out var uri) || (uri.Scheme != "https" && uri.Scheme != "http"))
                throw PortalException.Invalid($"{v} isn't a full web address. It should start with https://", field);
            if (!string.IsNullOrEmpty(uri.Fragment)) throw PortalException.Invalid($"{v}: remove the # part. Return addresses can't have fragments.", field);
            if (!string.IsNullOrEmpty(uri.UserInfo)) throw PortalException.Invalid($"{v}: remove the user name from the address.", field);
            var local = uri.IsLoopback || uri.Host == "localhost";
            if (production && local) throw PortalException.Invalid($"{v} points at a local machine. Production addresses must be public.", field);
            if (uri.Scheme == "http" && (production || !local))
                throw PortalException.Invalid($"{v} must use https. Plain http is only allowed for localhost while testing.", field);
        }
        return list;
    }

    private static string Capitalise(string s) => s.Length == 0 ? s : char.ToUpperInvariant(s[0]) + s[1..];
}
