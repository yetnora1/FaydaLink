using System.Text.Json.Nodes;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;

namespace ReadyLink.Portal.Security;

/// <summary>
/// An append-only record of who did what, when and from where: sign-ins (including failures and lockouts),
/// account changes, document access, setup changes and every review decision.
/// </summary>
public sealed class AuditLog
{
    public const int MaxEntries = 20_000;
    private readonly Store _store;
    private readonly TimeProvider _time;
    private readonly IHttpContextAccessor _http;

    public AuditLog(Store store, TimeProvider time, IHttpContextAccessor http)
    {
        _store = store;
        _time = time;
        _http = http;
    }

    /// <summary>Adds an entry inside a write the caller already holds, so the change and its record are saved together.</summary>
    public void Record(StoreData d, Actor? actor, string action, string detail, string? target = null, bool success = true, string? email = null)
    {
        d.Audit.Add(new AuditEntry
        {
            At = _time.GetUtcNow(),
            UserId = actor?.Id,
            UserEmail = actor?.Email is { Length: > 0 } e ? e : email,
            Role = actor?.Role,
            OrganisationId = actor?.OrganisationId,
            Ip = _http.HttpContext?.Connection.RemoteIpAddress?.ToString(),
            Action = action,
            Success = success,
            Target = target,
            Detail = detail,
        });
        if (d.Audit.Count > MaxEntries) d.Audit.RemoveRange(0, d.Audit.Count - MaxEntries);
    }

    public void Write(Actor? actor, string action, string detail, string? target = null, bool success = true, string? email = null) =>
        _store.Write(d => Record(d, actor, action, detail, target, success, email));

    public JsonArray Query(string? search, string? action, int take = 300)
    {
        take = Math.Clamp(take, 1, 1000);
        return _store.Read(d =>
        {
            var orgNames = d.Organisations.ToDictionary(o => o.Id, o => o.Name);
            IEnumerable<AuditEntry> q = d.Audit.AsEnumerable().Reverse();
            if (!string.IsNullOrWhiteSpace(action)) q = q.Where(a => a.Action.StartsWith(action, StringComparison.Ordinal));
            if (!string.IsNullOrWhiteSpace(search))
            {
                var s = search.Trim();
                q = q.Where(a => (a.UserEmail?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false)
                                 || a.Detail.Contains(s, StringComparison.OrdinalIgnoreCase)
                                 || (a.Ip?.Contains(s, StringComparison.Ordinal) ?? false)
                                 || (a.Target?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false));
            }
            return new JsonArray(q.Take(take).Select(a => (JsonNode)new JsonObject
            {
                ["at"] = a.At,
                ["user"] = a.UserEmail,
                ["role"] = a.Role,
                ["organisation"] = a.OrganisationId is not null && orgNames.TryGetValue(a.OrganisationId, out var n) ? n : null,
                ["ip"] = a.Ip,
                ["action"] = a.Action,
                ["success"] = a.Success,
                ["target"] = a.Target,
                ["detail"] = a.Detail,
            }).ToArray());
        });
    }
}
