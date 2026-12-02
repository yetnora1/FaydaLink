using System.Text.Json;
using System.Text.Json.Serialization;

namespace ReadyLink.Portal.Domain;

public sealed record RegisterEntry(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("legalName")] string LegalName,
    [property: JsonPropertyName("category")] string Category,
    [property: JsonPropertyName("type")] string Type);

public sealed record RegisterFile(
    [property: JsonPropertyName("source")] string Source,
    [property: JsonPropertyName("retrieved")] string Retrieved,
    [property: JsonPropertyName("count")] int Count,
    [property: JsonPropertyName("institutions")] List<RegisterEntry> Institutions);

/// <summary>
/// Every financial institution licensed by the National Bank of Ethiopia: banks, insurers, microfinance institutions,
/// capital goods finance companies, payment system operators, payment instrument issuers and forex bureaus.
/// Loaded from nbe-register.json, which was built from the NBE's public register.
/// </summary>
public sealed class InstitutionRegister
{
    public InstitutionRegister(string path)
    {
        var file = JsonSerializer.Deserialize<RegisterFile>(File.ReadAllText(path))
            ?? throw new InvalidOperationException("The institution register could not be read.");
        Source = file.Source;
        Retrieved = file.Retrieved;
        All = file.Institutions;
        _byId = All.ToDictionary(i => i.Id, StringComparer.Ordinal);
    }

    public string Source { get; }
    public string Retrieved { get; }
    public IReadOnlyList<RegisterEntry> All { get; }
    private readonly Dictionary<string, RegisterEntry> _byId;

    public RegisterEntry? Find(string? id) => id is not null && _byId.TryGetValue(id, out var e) ? e : null;

    /// <summary>A register entry whose name matches, ignoring case, punctuation and "S.C." style suffixes.</summary>
    public RegisterEntry? FindByName(string name)
    {
        var key = Normalise(name);
        return All.FirstOrDefault(e => Normalise(e.Name) == key || Normalise(e.LegalName) == key);
    }

    public static string Normalise(string name)
    {
        var letters = new string(name.ToLowerInvariant().Where(char.IsLetterOrDigit).ToArray());
        foreach (var suffix in new[] { "sco", "sc", "plc" })
            if (letters.EndsWith(suffix, StringComparison.Ordinal) && letters.Length > suffix.Length + 3) letters = letters[..^suffix.Length];
        return letters;
    }

    public static readonly Dictionary<string, string> CategoryLabels = new()
    {
        ["bank"] = "Banks",
        ["insurer"] = "Insurers",
        ["microfinance"] = "Microfinance institutions",
        ["capital-goods"] = "Capital goods finance companies",
        ["payment-operator"] = "Payment system operators",
        ["payment-issuer"] = "Payment instrument issuers",
        ["forex-bureau"] = "Forex bureaus",
    };
}
