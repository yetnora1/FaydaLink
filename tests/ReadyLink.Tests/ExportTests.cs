using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Services;

namespace ReadyLink.Tests;

/// <summary>Read-only exports for FaydaVerse's partner portal and the pilot's reporting.</summary>
public class ExportTests
{
    [Fact]
    public async Task Exports_need_an_administrator_or_an_export_token()
    {
        using var h = new PortalHarness();
        var (inst, _, _) = await h.SignUpAsync();
        var (reviewer, _) = await h.TeamAsync(Roles.Reviewer);
        var (admin, _) = await h.TeamAsync(Roles.Admin);

        foreach (var path in new[] { "/api/export/requests", "/api/export/measures.csv", "/api/export/events" })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await h.Anonymous.GetAsync(path)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await inst.GetAsync(path)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await reviewer.GetAsync(path)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await admin.GetAsync(path)).StatusCode);
        }
        Assert.Equal(HttpStatusCode.Forbidden, (await reviewer.PostAsJsonAsync("/api/admin/export-tokens", new { name = "partner portal" })).StatusCode);
    }

    [Fact]
    public async Task A_token_is_shown_once_kept_as_a_hash_and_stops_working_when_revoked()
    {
        using var h = new PortalHarness();
        var (_, id, _) = await h.SignUpAsync();
        var (admin, _) = await h.TeamAsync(Roles.Admin);

        var created = await admin.PostAsJsonAsync("/api/admin/export-tokens", new { name = "FaydaVerse partner portal" });
        var token = (await created.Content.ReadFromJsonAsync<JsonObject>())!["token"]!.GetValue<string>();
        Assert.StartsWith("rlx_", token);
        var stored = h.Services.GetRequiredService<Store>().Read(d => System.Text.Json.JsonSerializer.Serialize(d.ExportTokens));
        Assert.DoesNotContain(token, stored);
        var listed = (await admin.GetFromJsonAsync<JsonArray>("/api/admin/export-tokens"))!;
        Assert.DoesNotContain(token, listed.ToJsonString());

        var machine = h.Session();
        machine.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        var records = (await machine.GetFromJsonAsync<JsonObject>("/api/export/requests"))!;
        var request = records["requests"]!.AsArray().Single()!;
        Assert.Equal(id, request["id"]!.GetValue<string>());
        Assert.Equal(8, request["stages"]!.AsArray().Count);
        Assert.DoesNotContain("PasswordHash", records.ToJsonString());

        var wrong = h.Session();
        wrong.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token[..^2] + "xx");
        Assert.Equal(HttpStatusCode.Unauthorized, (await wrong.GetAsync("/api/export/requests")).StatusCode);

        var tokenId = listed.Single()!["id"]!.GetValue<string>();
        (await admin.DeleteAsync($"/api/admin/export-tokens/{tokenId}")).EnsureSuccessStatusCode();
        Assert.Equal(HttpStatusCode.Unauthorized, (await machine.GetAsync("/api/export/requests")).StatusCode);

        var audit = (await admin.GetFromJsonAsync<JsonArray>("/api/admin/audit?action=export."))!;
        Assert.Equal(2, audit.Count);
    }

    [Fact]
    public async Task The_measures_csv_has_one_row_per_institution_and_no_spreadsheet_formulas()
    {
        using var h = new PortalHarness();
        await h.SignUpAsync();
        var (admin, _) = await h.TeamAsync(Roles.Admin);
        var csv = await admin.GetStringAsync("/api/export/measures.csv");
        var lines = csv.TrimStart('﻿').TrimEnd().Split('\n');
        Assert.Equal(2, lines.Length);
        Assert.StartsWith("request_id,institution,type,started_at,live_at,days_to_live,complete_first_time", lines[0]);
        Assert.Contains("documents_institution_days", lines[0]);
        Assert.Contains("Awash Bank", lines[1]);

        Assert.Equal("\"'=HYPERLINK(\"\"x\"\")\"", ExportService.Cell("=HYPERLINK(\"x\")"));
        Assert.Equal("\"'+1+2\"", ExportService.Cell("+1+2"));     // a formula, not a number
        Assert.Equal("-1.5", ExportService.Cell("-1.5"));       // numbers stay numbers
        Assert.Equal("\"a,b\"", ExportService.Cell("a,b"));
    }

    [Fact]
    public async Task The_event_feed_returns_changes_after_a_moment()
    {
        using var h = new PortalHarness();
        await h.SignUpAsync();
        var (admin, _) = await h.TeamAsync(Roles.Admin);
        var all = (await admin.GetFromJsonAsync<JsonObject>("/api/export/events"))!;
        var events = all["events"]!.AsArray();
        Assert.NotEmpty(events);
        Assert.Contains(events, e => e!["type"]!.GetValue<string>() == "stage");
        var next = all["next"]!.GetValue<DateTimeOffset>();
        var later = (await admin.GetFromJsonAsync<JsonObject>($"/api/export/events?since={Uri.EscapeDataString(next.ToString("O"))}"))!;
        Assert.Empty(later["events"]!.AsArray());
    }
}
