using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;

namespace ReadyLink.Portal.Services;

public sealed record ExportTokenInput(string? Name);

/// <summary>
/// Read-only exports for other systems, such as FaydaVerse's partner portal and the pilot's reporting: every onboarding
/// record, the four pilot measures per institution, and a feed of changes. Machines use export tokens; people use an
/// administrator session.
/// </summary>
public sealed class ExportService
{
    private const string TokenPrefix = "rlx_";
    private readonly Store _store;
    private readonly AuditLog _audit;
    private readonly TimeProvider _time;

    public ExportService(Store store, AuditLog audit, TimeProvider time)
    {
        _store = store;
        _audit = audit;
        _time = time;
    }

    private DateTimeOffset Now => _time.GetUtcNow();

    // ---------------------------------------------------------------- exports

    /// <summary>Every onboarding record, without documents' contents or anyone's secrets.</summary>
    public JsonObject Records() => _store.Read(d =>
    {
        var now = Now;
        var orgs = d.Organisations.ToDictionary(o => o.Id);
        return new JsonObject
        {
            ["exportedAt"] = now,
            ["baselineDays"] = Catalog.BaselineDays,
            ["requests"] = new JsonArray(d.Requests.OrderBy(r => r.CreatedAt).Select(r => (JsonNode)new JsonObject
            {
                ["id"] = r.Id,
                ["createdAt"] = r.CreatedAt,
                ["liveAt"] = r.LiveAt,
                ["daysToLive"] = r.LiveAt is { } live ? Math.Round((live - r.CreatedAt).TotalDays, 2) : null,
                ["institution"] = new JsonObject
                {
                    ["name"] = r.Profile.Name,
                    ["type"] = r.Profile.Type,
                    ["nbeRegisterId"] = orgs.TryGetValue(r.OrganisationId, out var o) ? o.RegisterId : null,
                    ["useCase"] = r.Profile.UseCase,
                    ["contact"] = new JsonObject { ["name"] = r.Profile.ContactName, ["email"] = r.Profile.ContactEmail },
                    ["technicalContact"] = new JsonObject { ["name"] = r.Profile.TechContactName, ["email"] = r.Profile.TechContactEmail },
                },
                ["stages"] = new JsonArray(Catalog.Stages.Select(info =>
                {
                    var s = r.Stages[info.Key];
                    var (inst, team) = OnboardingService.TimeSplit(s, now);
                    return (JsonNode)new JsonObject
                    {
                        ["stage"] = info.Key.ToString(),
                        ["status"] = s.Status.ToString(),
                        ["startedAt"] = s.StartedAt,
                        ["completedAt"] = s.CompletedAt,
                        ["institutionDays"] = Math.Round(inst, 2),
                        ["teamDays"] = Math.Round(team, 2),
                    };
                }).ToArray()),
                ["dataAccess"] = new JsonObject
                {
                    ["claims"] = new JsonArray(r.DataAccess.Claims.Select(c => (JsonNode)c!).ToArray()),
                    ["authMethods"] = new JsonArray(r.DataAccess.AuthMethods.Select(c => (JsonNode)c!).ToArray()),
                    ["decision"] = r.DataAccess.Decision.ToString(),
                },
                ["signingKeyId"] = r.Keys.PublicJwk?.Kid,
                ["testClientId"] = r.App.ClientId,
                ["faydaClientIds"] = new JsonObject(r.Credentials.Select(kv => new KeyValuePair<string, JsonNode?>(kv.Key, kv.Value.ClientId))),
                ["timesSentBack"] = r.ReturnedCount,
                ["questions"] = new JsonObject
                {
                    ["asked"] = r.Questions.Count,
                    ["answeredByArticles"] = r.Questions.Count(q => q.AnsweredBy == "hub"),
                    ["answeredByTeam"] = r.Questions.Count(q => q.AnsweredBy == "team"),
                    ["medianTeamAnswerHours"] = MedianHours(r),
                },
            }).ToArray()),
        };
    });

    /// <summary>The pilot measures, one row per institution, for a spreadsheet.</summary>
    public string MeasuresCsv() => _store.Read(d =>
    {
        var now = Now;
        var stages = Catalog.Stages.Where(s => s.Key is not StageKey.Request and not StageKey.Live).ToList();
        var header = new List<string>
        {
            "request_id", "institution", "type", "started_at", "live_at", "days_to_live", "complete_first_time", "times_sent_back",
            "questions", "answered_by_articles", "answered_by_team", "median_team_answer_hours",
        };
        foreach (var s in stages) header.AddRange(new[] { $"{Snake(s.Key)}_status", $"{Snake(s.Key)}_institution_days", $"{Snake(s.Key)}_team_days" });

        var sb = new StringBuilder().AppendLine(string.Join(',', header));
        foreach (var r in d.Requests.OrderBy(r => r.CreatedAt))
        {
            var reviewed = r.Stages[StageKey.GoLive].History.Any(h => h.Status == StageStatus.WaitingOnTeam);
            var row = new List<string?>
            {
                r.Id, r.Profile.Name, r.Profile.Type, Iso(r.CreatedAt), Iso(r.LiveAt),
                r.LiveAt is { } live ? Num((live - r.CreatedAt).TotalDays) : "",
                reviewed ? (r.ReturnedCount == 0 ? "yes" : "no") : "",
                r.ReturnedCount.ToString(CultureInfo.InvariantCulture),
                r.Questions.Count.ToString(CultureInfo.InvariantCulture),
                r.Questions.Count(q => q.AnsweredBy == "hub").ToString(CultureInfo.InvariantCulture),
                r.Questions.Count(q => q.AnsweredBy == "team").ToString(CultureInfo.InvariantCulture),
                MedianHours(r) is { } h ? Num(h) : "",
            };
            foreach (var s in stages)
            {
                var (inst, team) = OnboardingService.TimeSplit(r.Stages[s.Key], now);
                row.AddRange(new[] { r.Stages[s.Key].Status.ToString(), Num(inst), Num(team) });
            }
            sb.AppendLine(string.Join(',', row.Select(Cell)));
        }
        return sb.ToString();
    });

    /// <summary>Stage changes and timeline entries after a moment, oldest first (at most 1,000), for systems that poll.</summary>
    public JsonObject Events(DateTimeOffset? since) => _store.Read(d =>
    {
        var events = d.Requests.SelectMany(r =>
            r.Stages.Values.SelectMany(s => s.History.Select(h => (h.At, Node: (JsonNode)new JsonObject
            {
                ["at"] = h.At, ["requestId"] = r.Id, ["institution"] = r.Profile.Name, ["type"] = "stage",
                ["stage"] = s.Stage.ToString(), ["status"] = h.Status.ToString(),
            })))
            .Concat(r.Timeline.Select(t => (t.At, Node: (JsonNode)new JsonObject
            {
                ["at"] = t.At, ["requestId"] = r.Id, ["institution"] = r.Profile.Name, ["type"] = "timeline", ["text"] = t.Text,
            }))))
            .Where(e => since is null || e.At > since)
            .OrderBy(e => e.At)
            .Take(1000)
            .ToList();
        return new JsonObject
        {
            ["exportedAt"] = Now,
            ["next"] = events.Count > 0 ? events[^1].At : since,
            ["events"] = new JsonArray(events.Select(e => e.Node).ToArray()),
        };
    });

    // ---------------------------------------------------------------- tokens

    public JsonArray Tokens(Actor a)
    {
        RequireAdmin(a);
        return _store.Read(d => new JsonArray(d.ExportTokens.Where(t => t.RevokedAt is null).OrderBy(t => t.CreatedAt).Select(t => (JsonNode)new JsonObject
        {
            ["id"] = t.Id, ["name"] = t.Name, ["prefix"] = t.Prefix, ["createdAt"] = t.CreatedAt, ["createdBy"] = t.CreatedBy, ["lastUsedAt"] = t.LastUsedAt,
        }).ToArray()));
    }

    /// <summary>Creates a token and returns it. It's shown this once; only its SHA-256 hash is kept.</summary>
    public string CreateToken(Actor a, ExportTokenInput input)
    {
        RequireAdmin(a);
        var name = (input.Name ?? "").Trim();
        if (name.Length is < 2 or > 60) throw PortalException.Invalid("Name it after the system that will use it, in 2 to 60 characters.", "name");
        var raw = TokenPrefix + Base64UrlToken(32);
        _store.Write(d =>
        {
            if (d.ExportTokens.Count(t => t.RevokedAt is null) >= 10) throw PortalException.Conflict("There are already 10 export tokens. Revoke one first.");
            d.ExportTokens.Add(new ExportToken
            {
                Id = OnboardingService.NewId("etk-"), Name = name, Hash = Hash(raw), Prefix = raw[..10], CreatedAt = Now, CreatedBy = a.Email,
            });
            _audit.Record(d, a, "export.token_created", $"Created export token \"{name}\".");
        });
        return raw;
    }

    public void RevokeToken(Actor a, string id)
    {
        RequireAdmin(a);
        _store.Write(d =>
        {
            var t = d.ExportTokens.FirstOrDefault(x => x.Id == id && x.RevokedAt is null) ?? throw PortalException.NotFound("That token wasn't found.");
            t.RevokedAt = Now;
            _audit.Record(d, a, "export.token_revoked", $"Revoked export token \"{t.Name}\".");
        });
    }

    /// <summary>The token's name if it's valid and not revoked. Comparison is on hashes, in constant time.</summary>
    public string? Authenticate(string? bearer)
    {
        if (string.IsNullOrEmpty(bearer) || !bearer.StartsWith(TokenPrefix, StringComparison.Ordinal) || bearer.Length > 100) return null;
        var hash = Encoding.ASCII.GetBytes(Hash(bearer));
        var match = _store.Read(d => d.ExportTokens.FirstOrDefault(t => t.RevokedAt is null && CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(t.Hash), hash)));
        if (match is null) return null;
        if (match.LastUsedAt is null || Now - match.LastUsedAt > TimeSpan.FromMinutes(5))
            _store.Write(d => { if (d.ExportTokens.FirstOrDefault(t => t.Id == match.Id) is { } t) t.LastUsedAt = Now; });
        return match.Name;
    }

    // ---------------------------------------------------------------- helpers

    private static double? MedianHours(OnboardingRequest r)
    {
        var hours = r.Questions.Where(q => q.AnsweredBy == "team" && q.AnsweredAt is not null)
            .Select(q => (q.AnsweredAt!.Value - q.AskedAt).TotalHours).OrderBy(x => x).ToList();
        if (hours.Count == 0) return null;
        var mid = hours.Count / 2;
        return Math.Round(hours.Count % 2 == 1 ? hours[mid] : (hours[mid - 1] + hours[mid]) / 2, 2);
    }

    private static string Snake(StageKey k) => string.Concat(k.ToString().Select((c, i) => i > 0 && char.IsUpper(c) ? "_" + char.ToLowerInvariant(c) : char.ToLowerInvariant(c).ToString()));
    private static string Iso(DateTimeOffset? t) => t?.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture) ?? "";
    private static string Num(double v) => Math.Round(v, 2).ToString(CultureInfo.InvariantCulture);

    /// <summary>Quotes a CSV cell, and stops spreadsheet formulas: text starting with = + - @ is prefixed with an apostrophe.</summary>
    internal static string Cell(string? value)
    {
        var v = value ?? "";
        if (v.Length > 0 && "=+-@\t\r".Contains(v[0]) && !double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out _)) v = "'" + v;
        return v.IndexOfAny(new[] { ',', '"', '\n', '\r' }) >= 0 || v.StartsWith('\'') ? $"\"{v.Replace("\"", "\"\"")}\"" : v;
    }

    private static string Hash(string raw) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw)));
    private static string Base64UrlToken(int bytes) => Convert.ToBase64String(RandomNumberGenerator.GetBytes(bytes)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static void RequireAdmin(Actor a)
    {
        if (!a.IsAdmin) throw new PortalException(403, "Only administrators manage exports.");
    }
}
