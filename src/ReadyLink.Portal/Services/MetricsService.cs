using System.Text.Json.Nodes;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;

namespace ReadyLink.Portal.Services;

/// <summary>
/// The four things the FaydaVerse 02 pilot measures, computed from the onboarding records:
/// days from request to go-live (against 14), days in each stage, share complete the first time,
/// and questions per partner with how fast they're answered.
/// </summary>
public sealed class MetricsService
{
    private readonly Store _store;
    private readonly TimeProvider _time;

    public MetricsService(Store store, TimeProvider time)
    {
        _store = store;
        _time = time;
    }

    public JsonObject Compute() => _store.Read(d =>
    {
        var now = _time.GetUtcNow();
        var all = d.Requests;
        var live = all.Where(r => r.LiveAt is not null).ToList();
        var daysToLive = live.Select(r => (r.LiveAt!.Value - r.CreatedAt).TotalDays).ToList();

        var reviewed = all.Where(r => r.Stages[StageKey.GoLive].History.Any(h => h.Status == StageStatus.WaitingOnTeam)).ToList();
        var firstTime = reviewed.Count(r => r.ReturnedCount == 0);

        var stages = new JsonArray();
        foreach (var info in Catalog.Stages.Where(s => s.Key is not StageKey.Request and not StageKey.Live))
        {
            var finished = all.Select(r => r.Stages[info.Key]).Where(s => s.Status == StageStatus.Done && s.StartedAt is not null).ToList();
            var splits = finished.Select(s => OnboardingService.TimeSplit(s, now)).ToList();
            var openNow = all.Count(r => r.Stages[info.Key].Status is StageStatus.InProgress or StageStatus.Returned or StageStatus.WaitingOnTeam);
            stages.Add(new JsonObject
            {
                ["stage"] = info.Key.ToString(),
                ["title"] = info.Title,
                ["track"] = info.Track,
                ["completed"] = finished.Count,
                ["openNow"] = openNow,
                ["medianDays"] = Round(Median(splits.Select(s => s.institution + s.team))),
                ["medianInstitutionDays"] = Round(Median(splits.Select(s => s.institution))),
                ["medianTeamDays"] = Round(Median(splits.Select(s => s.team))),
            });
        }

        var questions = all.SelectMany(r => r.Questions).ToList();
        var answered = questions.Where(q => q.AnsweredAt is not null).ToList();
        var byTeam = answered.Where(q => q.AnsweredBy == "team").ToList();

        return new JsonObject
        {
            ["baselineDays"] = Catalog.BaselineDays,
            ["requests"] = all.Count,
            ["live"] = live.Count,
            ["inProgress"] = all.Count - live.Count,
            ["waitingOnTeamNow"] = all.Count(r => r.Stages.Values.Any(s => s.Status == StageStatus.WaitingOnTeam)),
            ["daysToLive"] = new JsonObject
            {
                ["median"] = Round(Median(daysToLive)),
                ["fastest"] = daysToLive.Count > 0 ? Round(daysToLive.Min()) : null,
                ["slowest"] = daysToLive.Count > 0 ? Round(daysToLive.Max()) : null,
                ["count"] = daysToLive.Count,
                ["each"] = new JsonArray(live.OrderBy(r => r.LiveAt).Select(r => (JsonNode)new JsonObject
                {
                    ["id"] = r.Id, ["name"] = r.Profile.Name, ["days"] = Round((r.LiveAt!.Value - r.CreatedAt).TotalDays),
                }).ToArray()),
            },
            ["firstTimeComplete"] = new JsonObject
            {
                ["share"] = reviewed.Count > 0 ? Math.Round((double)firstTime / reviewed.Count, 3) : null,
                ["count"] = firstTime,
                ["of"] = reviewed.Count,
            },
            ["questions"] = new JsonObject
            {
                ["total"] = questions.Count,
                ["perInstitution"] = all.Count > 0 ? Math.Round((double)questions.Count / all.Count, 2) : null,
                ["answeredByArticles"] = answered.Count(q => q.AnsweredBy == "hub"),
                ["answeredByTeam"] = byTeam.Count,
                ["open"] = questions.Count - answered.Count,
                ["medianTeamAnswerHours"] = Round(Median(byTeam.Select(q => (q.AnsweredAt!.Value - q.AskedAt).TotalHours))),
            },
            ["stages"] = stages,
        };
    });

    internal static double? Median(IEnumerable<double> values)
    {
        var v = values.OrderBy(x => x).ToList();
        if (v.Count == 0) return null;
        return v.Count % 2 == 1 ? v[v.Count / 2] : (v[v.Count / 2 - 1] + v[v.Count / 2]) / 2;
    }

    private static double? Round(double? v) => v is null ? null : Math.Round(v.Value, 1);
}
