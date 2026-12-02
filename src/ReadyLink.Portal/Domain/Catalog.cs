namespace ReadyLink.Portal.Domain;

public sealed record StageInfo(StageKey Key, string Track, string Title, string Summary);
public sealed record ClaimInfo(string Key, string Label, string Description, bool Sensitive);
public sealed record AuthMethodInfo(string Key, string Acr, string Label, bool Sensitive);
public sealed record DocumentRequirement(string Kind, string Label, string Help, string[]? OnlyFor = null);
public sealed record OptionInfo(string Key, string Label);

/// <summary>
/// Fixed lists the portal works from. The documents and approval rules here are an example for the
/// prototype; the real lists must come from FaydaVerse during the immersion.
/// </summary>
public static class Catalog
{
    public const double BaselineDays = 14;

    public static readonly StageInfo[] Stages =
    {
        new(StageKey.Request, "start", "Tell us about you", "Who you are and what you want to use Fayda for."),
        new(StageKey.Documents, "paperwork", "Send your documents", "Registration, licence and the signed agreement."),
        new(StageKey.DataAccess, "paperwork", "Choose the data you need", "The details you'll receive and how people sign in."),
        new(StageKey.Keys, "technical", "Set up your keys", "A key pair that proves requests come from you."),
        new(StageKey.AppSetup, "technical", "Register your test app", "Where people return after signing in."),
        new(StageKey.Testing, "technical", "Test your connection", "Run a full sign-in from your app."),
        new(StageKey.GoLive, "final", "Go-live review", "A final check before production access."),
        new(StageKey.Live, "final", "Live", "Connected to production."),
    };

    public static StageInfo Info(StageKey key) => Stages.First(s => s.Key == key);

    public static readonly OptionInfo[] InstitutionTypes =
    {
        new("Bank", "Bank"),
        new("Insurer", "Insurance company"),
        new("Microfinance", "Microfinance institution"),
        new("CapitalGoods", "Capital goods finance company"),
        new("PaymentOperator", "Payment system operator"),
        new("PaymentIssuer", "Payment instrument issuer"),
        new("ForexBureau", "Forex bureau"),
        new("Government", "Government agency"),
        new("Other", "Other organisation"),
    };

    /// <summary>
    /// Types licensed by the National Bank of Ethiopia. Organisations of these types must be chosen from the NBE register,
    /// and may receive standard identity details without manual review.
    /// </summary>
    public static readonly HashSet<string> LicensedTypes = new()
    {
        "Bank", "Insurer", "Microfinance", "CapitalGoods", "PaymentOperator", "PaymentIssuer", "ForexBureau",
    };

    public static readonly OptionInfo[] Stacks =
    {
        new("dotnet", ".NET"),
        new("node", "Node.js"),
        new("php", "PHP"),
        new("java", "Java"),
        new("python", "Python"),
        new("other", "Something else"),
    };

    public static readonly ClaimInfo[] Claims =
    {
        new("name", "Full name", "The person's name as registered.", false),
        new("birthdate", "Date of birth", "Year, month and day.", false),
        new("gender", "Gender", "As registered.", false),
        new("phone_number", "Phone number", "The number linked to their Fayda record.", false),
        new("email", "Email", "If they registered one.", false),
        new("address", "Address", "Region, zone, woreda and kebele.", false),
        new("nationality", "Nationality", "As registered.", false),
        new("picture", "Photo", "Their registered face photo. Needs review.", true),
        new("individual_id", "ID number", "Their Fayda number. Copying or storing it is restricted. Needs review.", true),
    };

    public static readonly AuthMethodInfo[] AuthMethods =
    {
        new("otp", "mosip:idp:acr:generated-code", "One-time code by SMS", false),
        new("biometrics", "mosip:idp:acr:biometrics", "Fingerprint or face", true),
    };

    public static readonly DocumentRequirement[] Documents =
    {
        new("registration", "Registration and TIN", "Your registration certificate, showing your registration number and TIN."),
        new("licence", "NBE licence", "Your current licence from the National Bank of Ethiopia.",
            new[] { "Bank", "Insurer", "Microfinance", "CapitalGoods", "PaymentOperator", "PaymentIssuer", "ForexBureau" }),
        new("mandate", "Establishment legislation", "The proclamation or regulation that sets up your agency.", new[] { "Government" }),
        new("agreement", "Signed Relying Party Agreement", "FaydaVerse's agreement, signed by someone allowed to sign for you."),
    };

    public static IEnumerable<DocumentRequirement> DocumentsFor(string type) =>
        Documents.Where(d => d.OnlyFor is null || d.OnlyFor.Contains(type));

    public static readonly string[] AllowedUploadTypes = { "application/pdf", "image/png", "image/jpeg" };
    public const long MaxUploadBytes = 10 * 1024 * 1024;
}
