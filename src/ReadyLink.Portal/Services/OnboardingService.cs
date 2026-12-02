using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Security;

namespace ReadyLink.Portal.Services;

public sealed record ProfileInput(string? UseCase, string? TechContactName, string? TechContactEmail, string? Stack,
    string? TechContactPhone = null, string? LegalContactName = null, string? LegalContactPhone = null, string? RegistrationNumber = null,
    string? TaxId = null, string? LegislationNumber = null, string? Website = null, string? Address = null, string? Description = null);
public sealed record DataAccessInput(List<string>? Claims, List<string>? AuthMethods, string? Purpose);
public sealed record KeysInput(string? PublicKey, string? Certificate);
public sealed record AppInput(string? AppName, List<string>? RedirectUris, string? EncryptionPublicKey);
public sealed record GoLiveInput(string? SecurityContactEmail, List<string>? ProductionRedirectUris);
public sealed record ReviewInput(bool Approve, string? Note, List<string>? ReturnKinds);
public sealed record QuestionInput(string? Text, StageKey? Stage, string? ArticleId);
public sealed record AnswerInput(string? Text);
public sealed record UploadInput(string Kind, string FileName, byte[] Content);
public sealed record DocumentFile(byte[] Content, string FileName, string ContentType);

/// <summary>What the test sign-in service needs to know about a registered test app.</summary>
public sealed record ClientSnapshot(
    string RequestId, string ClientId, string InstitutionName, string AppName, RsaJwk PublicJwk,
    IReadOnlyList<string> RedirectUris, IReadOnlyList<string> AllowedClaims, IReadOnlyList<string> AllowedAcrs,
    RsaJwk? EncryptionJwk);

/// <summary>
/// Every change to an onboarding request goes through here. Paperwork (documents, data access) and technical
/// setup (keys, test app, connection test) run side by side; go-live needs both.
/// Each method checks who is acting: institutions only see and change their own request; only the onboarding team reviews.
/// </summary>
public sealed class OnboardingService
{
    public static readonly JsonSerializerOptions ViewJson = new(JsonSerializerDefaults.Web)
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        Converters = { new JsonStringEnumConverter() },
    };

    private static readonly string[] TestSteps = { "authorize", "signin", "token", "userinfo" };
    private const string IdAlphabet = "abcdefghjkmnpqrstuvwxyz23456789";

    private readonly Store _store;
    private readonly TimeProvider _time;
    private readonly AnswersService _answers;
    private readonly AuditLog _audit;
    private readonly IDataProtector _files;

    public OnboardingService(Store store, TimeProvider time, AnswersService answers, AuditLog audit, IDataProtectionProvider protection)
    {
        _store = store;
        _time = time;
        _answers = answers;
        _audit = audit;
        _files = protection.CreateProtector("ReadyLink.Documents.v1");
    }

    private DateTimeOffset Now => _time.GetUtcNow();

    // ---------------------------------------------------------------- queries

    public JsonArray List(Actor a) => _store.Read(d => new JsonArray(d.Requests
        .Where(r => a.IsTeam || r.OrganisationId == a.OrganisationId)
        .OrderBy(r => r.LiveAt is not null).ThenByDescending(r => r.CreatedAt)
        .Select(r => (JsonNode)Summary(r)).ToArray()));

    public JsonObject Get(string id, Actor a) => _store.Read(d =>
    {
        var r = Find(d, id, a);
        var view = View(r);
        // The real Fayda environments the administrators have checked and offered, and this institution's client IDs in them.
        view["fayda"] = new JsonObject
        {
            ["environments"] = IntegrationService.PublicEnvironments(d),
            ["credentials"] = IntegrationService.CredentialsView(r),
        };
        return view;
    });

    public JsonArray Queue(Actor a)
    {
        RequireTeam(a);
        return _store.Read(d => BuildQueue(d));
    }

    public ClientSnapshot? FindClient(string? clientId)
    {
        if (string.IsNullOrEmpty(clientId)) return null;
        return _store.Read(d =>
        {
            var r = d.Requests.FirstOrDefault(x => x.App.ClientId == clientId);
            if (r?.Keys.PublicJwk is null) return null;
            var claims = r.DataAccess.Claims.Count > 0
                ? r.DataAccess.Claims
                : Catalog.Claims.Where(c => !c.Sensitive).Select(c => c.Key).ToList();
            var methods = r.DataAccess.AuthMethods.Count > 0 ? r.DataAccess.AuthMethods : new List<string> { "otp" };
            var acrs = Catalog.AuthMethods.Where(m => methods.Contains(m.Key)).Select(m => m.Acr).ToList();
            return new ClientSnapshot(r.Id, r.App.ClientId!, r.Profile.Name, r.App.AppName, r.Keys.PublicJwk,
                r.App.RedirectUris.ToList(), claims.ToList(), acrs, r.App.EncryptionJwk);
        });
    }

    /// <summary>Decrypts a stored document for someone allowed to see it, and records that it was opened.</summary>
    public DocumentFile? GetDocument(string id, string docId, Actor a)
    {
        var (doc, path) = _store.Read(d =>
        {
            var r = Find(d, id, a);
            var doc = r.Documents.FirstOrDefault(x => x.Id == docId) ?? throw PortalException.NotFound("That document wasn't found.");
            return (doc, $"{r.Id}/{doc.Id}");
        });
        if (_store.GetBlob(path) is not { } stored) return null;
        byte[] content;
        try { content = _files.Unprotect(stored); }
        catch (CryptographicException) { throw new PortalException(500, "This document couldn't be decrypted. The server's keys may have changed."); }
        _audit.Write(a, "document.opened", $"Opened {doc.FileName}.", doc.Id);
        return new DocumentFile(content, doc.FileName, doc.ContentType);
    }

    // ---------------------------------------------------------------- institution actions

    public void UpdateProfile(string id, ProfileInput input, Actor a)
    {
        RequireInstitution(a);
        Authorize(id, a);
        var useCase = Rules.Text(input.UseCase, "useCase", "what you'll use Fayda for", 10, 1000);
        var techName = Rules.Text(input.TechContactName, "techContactName", "a technical contact name", 2, 120);
        var techEmail = Rules.Email(input.TechContactEmail, "techContactEmail", "a technical contact email");
        var stack = Rules.OneOf(input.Stack, Catalog.Stacks, "stack", "what your team builds with");
        var techPhone = Rules.Phone(input.TechContactPhone, "techContactPhone");
        var legalName = Rules.OptionalText(input.LegalContactName, "legalContactName", 2, 120);
        var legalPhone = Rules.Phone(input.LegalContactPhone, "legalContactPhone");
        var regNo = Rules.OptionalText(input.RegistrationNumber, "registrationNumber", 2, 60);
        var tin = Rules.OptionalText(input.TaxId, "taxId", 4, 30);
        var legislation = Rules.OptionalText(input.LegislationNumber, "legislationNumber", 2, 60);
        var website = Rules.Website(input.Website, "website");
        var address = Rules.OptionalText(input.Address, "address", 4, 200);
        var description = Rules.OptionalText(input.Description, "description", 10, 600);
        _store.Write(d =>
        {
            var r = Find(d, id, a);
            if (r.LiveAt is not null) throw PortalException.Conflict("You're already live. Contact the onboarding team to change these details.");
            r.Profile.UseCase = useCase;
            r.Profile.TechContactName = techName;
            r.Profile.TechContactEmail = techEmail;
            r.Profile.Stack = stack;
            r.Profile.TechContactPhone = techPhone;
            r.Profile.LegalContactName = legalName;
            r.Profile.LegalContactPhone = legalPhone;
            r.Profile.RegistrationNumber = regNo;
            r.Profile.TaxId = tin;
            r.Profile.LegislationNumber = legislation;
            r.Profile.Website = website;
            r.Profile.Address = address;
            r.Profile.Description = description;
            Log(r, a, "Updated the connection details.");
            _audit.Record(d, a, "request.updated", "Updated the connection details.", r.Id);
        });
    }

    public void AddDocument(string id, UploadInput upload, Actor a)
    {
        RequireInstitution(a);
        Authorize(id, a);
        if (upload.Content.Length == 0) throw PortalException.Invalid("That file is empty.", "file");
        if (upload.Content.Length > Catalog.MaxUploadBytes) throw PortalException.Invalid("That file is over 10 MB. Please upload a smaller copy.", "file");
        var contentType = SniffType(upload.Content) ?? throw PortalException.Invalid("Please upload a PDF, PNG or JPG file.", "file");
        var fileName = SafeFileName(upload.FileName, contentType);
        var sha = Convert.ToHexString(SHA256.HashData(upload.Content)).ToLowerInvariant();
        var encrypted = _files.Protect(upload.Content);

        _store.Write(d =>
        {
            var r = Find(d, id, a);
            var req = Catalog.DocumentsFor(r.Profile.Type).FirstOrDefault(x => x.Kind == upload.Kind)
                ?? throw PortalException.Invalid("That document isn't on your list.", "kind");
            var stage = r.Stage(StageKey.Documents);
            if (stage.Status == StageStatus.Done) throw PortalException.Conflict("Your documents are already accepted.");
            var existing = r.Documents.FirstOrDefault(x => x.Kind == upload.Kind);
            if (existing?.Status == DocumentStatus.Accepted) throw PortalException.Conflict($"Your {req.Label} is already accepted.");
            if (existing is not null)
            {
                r.Documents.Remove(existing);
                DeleteFile(r.Id, existing.Id);
            }
            var doc = new DocumentItem
            {
                Id = NewId("doc-"), Kind = upload.Kind, FileName = fileName, Size = upload.Content.Length, ContentType = contentType,
                UploadedAt = Now, UploadedBy = a.Name, Sha256 = sha,
            };
            r.Documents.Add(doc);
            SaveFile(r.Id, doc.Id, encrypted);
            Log(r, a, existing is null ? $"Uploaded the {req.Label}." : $"Replaced the {req.Label}.");
            _audit.Record(d, a, "document.uploaded", $"Uploaded {req.Label}: {fileName} ({upload.Content.Length:N0} bytes, SHA-256 {sha[..12]}…).", doc.Id);
            ReconcileDocuments(r, a);
        });
    }

    public JsonObject PreviewAccess(string id, DataAccessInput input, Actor a) => _store.Read(d =>
    {
        var r = Find(d, id, a);
        var p = Rules.PreviewAccess(r.Profile.Type, input.Claims ?? new(), input.AuthMethods ?? new());
        return new JsonObject { ["autoApproved"] = p.AutoApproved, ["reasons"] = new JsonArray(p.Reasons.Select(x => (JsonNode)x!).ToArray()) };
    });

    public void SetDataAccess(string id, DataAccessInput input, Actor a)
    {
        RequireInstitution(a);
        Authorize(id, a);
        var claims = (input.Claims ?? new()).Distinct().ToList();
        var methods = (input.AuthMethods ?? new()).Distinct().ToList();
        if (claims.Count == 0) throw PortalException.Invalid("Choose at least one detail you need.", "claims");
        if (claims.Any(c => Catalog.Claims.All(x => x.Key != c))) throw PortalException.Invalid("One of the details isn't recognised.", "claims");
        if (methods.Count == 0) throw PortalException.Invalid("Choose at least one way for people to sign in.", "authMethods");
        if (methods.Any(m => Catalog.AuthMethods.All(x => x.Key != m))) throw PortalException.Invalid("One of the sign-in methods isn't recognised.", "authMethods");
        var purpose = Rules.Text(input.Purpose, "purpose", "why you need these details", 20, 1000);

        _store.Write(d =>
        {
            var r = Find(d, id, a);
            EnsureNotInGoLive(r);
            var preview = Rules.PreviewAccess(r.Profile.Type, claims, methods);
            r.DataAccess.Claims = Catalog.Claims.Select(c => c.Key).Where(claims.Contains).ToList();
            r.DataAccess.AuthMethods = Catalog.AuthMethods.Select(m => m.Key).Where(methods.Contains).ToList();
            r.DataAccess.Purpose = purpose;
            r.DataAccess.ReviewReasons = preview.Reasons;
            r.DataAccess.Note = null;
            if (preview.AutoApproved)
            {
                r.DataAccess.Decision = AccessDecision.AutoApproved;
                SetStatus(r, StageKey.DataAccess, StageStatus.Done);
                Log(r, a, "Sent the data request.");
                Log(r, Actor.System, "Approved the data request automatically under the standard identity policy.");
            }
            else
            {
                r.DataAccess.Decision = AccessDecision.NeedsReview;
                SetStatus(r, StageKey.DataAccess, StageStatus.WaitingOnTeam);
                Log(r, a, "Sent the data request for review.");
            }
            _audit.Record(d, a, "data_access.submitted",
                $"Asked for {string.Join(", ", r.DataAccess.Claims)} with {string.Join(", ", r.DataAccess.AuthMethods)}: {(preview.AutoApproved ? "approved automatically" : "sent for review")}.", r.Id);
            Refresh(r);
        });
    }

    public void SetKeys(string id, KeysInput input, Actor a)
    {
        RequireInstitution(a);
        Authorize(id, a);
        var result = Rules.CheckPublicKey(input.PublicKey, input.Certificate, Now);
        _store.Write(d =>
        {
            var r = Find(d, id, a);
            EnsureNotInGoLive(r);
            var changed = r.Keys.PublicJwk is not null && !r.Keys.PublicJwk.SamePublicKey(result.PublicJwk);
            r.Keys = new KeySetup
            {
                PublicJwk = result.PublicJwk, CertificateSubject = result.CertificateSubject,
                CertificateNotAfter = result.CertificateNotAfter, SubmittedAt = Now,
            };
            SetStatus(r, StageKey.Keys, StageStatus.Done);
            Log(r, a, changed ? "Replaced the signing key." : "Added a signing key.");
            _audit.Record(d, a, changed ? "keys.replaced" : "keys.added", $"Signing key {result.PublicJwk.Kid}.", r.Id);
            if (changed) ResetConnectionTest(r, "The key changed, so the connection test starts again.");
            Refresh(r);
        });
    }

    public JsonObject RegisterApp(string id, AppInput input, Actor a)
    {
        RequireInstitution(a);
        Authorize(id, a);
        var name = Rules.Text(input.AppName, "appName", "your app's name", 2, 80);
        var uris = Rules.RedirectUris(input.RedirectUris, production: false);
        RsaJwk? enc = null;
        if (!string.IsNullOrWhiteSpace(input.EncryptionPublicKey))
        {
            try { enc = Rules.CheckPublicKey(input.EncryptionPublicKey, null, Now).PublicJwk; }
            catch (PortalException ex) { throw PortalException.Invalid(ex.Message, "encryptionPublicKey"); }
            enc.Use = "enc";
            enc.Alg = Jwe.Alg;
        }

        return _store.Write(d =>
        {
            var r = Find(d, id, a);
            EnsureNotInGoLive(r);
            if (r.Stage(StageKey.Keys).Status != StageStatus.Done) throw PortalException.Conflict("Set up your keys first.");
            var isNew = r.App.ClientId is null;
            r.App.ClientId ??= "rl_" + Base64Url.Encode(RandomNumberGenerator.GetBytes(18));
            r.App.AppName = name;
            r.App.RedirectUris = uris;
            r.App.EncryptionJwk = enc;
            r.App.RegisteredAt = Now;
            SetStatus(r, StageKey.AppSetup, StageStatus.Done);
            Log(r, a, isNew ? "Registered a test app." : "Updated the test app.");
            _audit.Record(d, a, isNew ? "app.registered" : "app.updated", $"Test app {r.App.ClientId} with return addresses {string.Join(", ", uris)}.", r.Id);
            ResetConnectionTest(r, isNew ? null : "The app settings changed, so the connection test starts again.");
            Refresh(r);
            return new JsonObject { ["clientId"] = r.App.ClientId };
        });
    }

    public void RequestGoLive(string id, GoLiveInput input, Actor a)
    {
        RequireInstitution(a);
        Authorize(id, a);
        var email = Rules.Email(input.SecurityContactEmail, "securityContactEmail", "a security contact email");
        var uris = Rules.RedirectUris(input.ProductionRedirectUris, production: true, field: "productionRedirectUris");
        _store.Write(d =>
        {
            var r = Find(d, id, a);
            var missing = MissingForGoLive(r);
            if (missing.Count > 0) throw PortalException.Conflict("Before go-live: " + string.Join(" ", missing));
            var status = r.Stage(StageKey.GoLive).Status;
            if (status is StageStatus.WaitingOnTeam or StageStatus.Done) throw PortalException.Conflict("Your go-live review is already underway.");
            r.GoLive = new GoLiveRequest { RequestedAt = Now, SecurityContactEmail = email, ProductionRedirectUris = uris };
            SetStatus(r, StageKey.GoLive, StageStatus.WaitingOnTeam);
            Log(r, a, "Asked for the go-live review.");
            _audit.Record(d, a, "golive.requested", $"Asked for go-live with production addresses {string.Join(", ", uris)}.", r.Id);
        });
    }

    public JsonObject Ask(string id, QuestionInput input, Actor a)
    {
        RequireInstitution(a);
        Authorize(id, a);
        var text = Rules.Text(input.Text, "text", "your question", 5, 2000);
        return _store.Write(d =>
        {
            var r = Find(d, id, a);
            var q = new Question { Id = NewId("q-"), Text = text, Stage = input.Stage, AskedAt = Now, AskedBy = a.Name };
            if (!string.IsNullOrEmpty(input.ArticleId))
            {
                var article = _answers.Get(input.ArticleId) ?? throw PortalException.Invalid("That article wasn't found.", "articleId");
                q.Answer = article.Title;
                q.AnsweredAt = Now;
                q.AnsweredBy = "hub";
                q.ArticleId = article.Id;
                Log(r, a, $"Found an answer in the help articles: {article.Title}");
            }
            else Log(r, a, "Asked the onboarding team a question.");
            r.Questions.Add(q);
            _audit.Record(d, a, "question.asked", q.AnsweredBy == "hub" ? "Asked a question answered by a help article." : "Asked the onboarding team a question.", r.Id);
            return new JsonObject { ["id"] = q.Id, ["answered"] = q.AnsweredBy is not null };
        });
    }

    // ---------------------------------------------------------------- onboarding team actions

    public void ReviewDocuments(string id, ReviewInput input, Actor a)
    {
        RequireTeam(a);
        var note = input.Approve ? null : Rules.Text(input.Note, "note", "a note saying what to change", 5, 1000);
        _store.Write(d =>
        {
            var r = Find(d, id, a);
            var stage = r.Stage(StageKey.Documents);
            if (stage.Status != StageStatus.WaitingOnTeam) throw PortalException.Conflict("These documents aren't waiting for review.");
            if (input.Approve)
            {
                foreach (var doc in r.Documents) { doc.Status = DocumentStatus.Accepted; doc.Note = null; }
                stage.Note = null;
                SetStatus(r, StageKey.Documents, StageStatus.Done);
                Log(r, a, "Accepted the documents.");
                _audit.Record(d, a, "review.documents", $"Accepted the documents of {r.Profile.Name}.", r.Id);
            }
            else
            {
                var kinds = input.ReturnKinds is { Count: > 0 } ? input.ReturnKinds : r.Documents.Select(x => x.Kind).ToList();
                foreach (var doc in r.Documents.Where(x => kinds.Contains(x.Kind))) { doc.Status = DocumentStatus.Returned; doc.Note = note; }
                foreach (var doc in r.Documents.Where(x => !kinds.Contains(x.Kind))) doc.Status = DocumentStatus.Accepted;
                stage.Note = note;
                r.ReturnedCount++;
                SetStatus(r, StageKey.Documents, StageStatus.Returned);
                Log(r, a, "Sent documents back: " + note);
                _audit.Record(d, a, "review.documents", $"Sent documents of {r.Profile.Name} back: {note}", r.Id);
            }
            Refresh(r);
        });
    }

    public void ReviewDataAccess(string id, ReviewInput input, Actor a)
    {
        RequireTeam(a);
        var note = input.Approve ? input.Note?.Trim() : Rules.Text(input.Note, "note", "a note saying what to change", 5, 1000);
        _store.Write(d =>
        {
            var r = Find(d, id, a);
            if (r.Stage(StageKey.DataAccess).Status != StageStatus.WaitingOnTeam) throw PortalException.Conflict("This data request isn't waiting for review.");
            if (input.Approve)
            {
                r.DataAccess.Decision = AccessDecision.Approved;
                r.DataAccess.Note = string.IsNullOrEmpty(note) ? null : note;
                SetStatus(r, StageKey.DataAccess, StageStatus.Done);
                Log(r, a, "Approved the data request.");
                _audit.Record(d, a, "review.data_access", $"Approved the data request of {r.Profile.Name}.", r.Id);
            }
            else
            {
                r.DataAccess.Decision = AccessDecision.Returned;
                r.DataAccess.Note = note;
                r.ReturnedCount++;
                r.Stage(StageKey.DataAccess).Note = note;
                SetStatus(r, StageKey.DataAccess, StageStatus.Returned);
                Log(r, a, "Sent the data request back: " + note);
                _audit.Record(d, a, "review.data_access", $"Sent the data request of {r.Profile.Name} back: {note}", r.Id);
            }
            Refresh(r);
        });
    }

    public void ReviewGoLive(string id, ReviewInput input, Actor a)
    {
        RequireTeam(a);
        var note = input.Approve ? null : Rules.Text(input.Note, "note", "a note saying what to change", 5, 1000);
        _store.Write(d =>
        {
            var r = Find(d, id, a);
            if (r.Stage(StageKey.GoLive).Status != StageStatus.WaitingOnTeam) throw PortalException.Conflict("This go-live request isn't waiting for review.");
            if (input.Approve)
            {
                SetStatus(r, StageKey.GoLive, StageStatus.Done);
                SetStatus(r, StageKey.Live, StageStatus.Done);
                r.LiveAt = Now;
                Log(r, a, "Approved go-live. The institution is live.");
                _audit.Record(d, a, "review.golive", $"Approved go-live for {r.Profile.Name}.", r.Id);
            }
            else
            {
                r.ReturnedCount++;
                r.Stage(StageKey.GoLive).Note = note;
                SetStatus(r, StageKey.GoLive, StageStatus.Returned);
                Log(r, a, "Sent the go-live request back: " + note);
                _audit.Record(d, a, "review.golive", $"Sent the go-live request of {r.Profile.Name} back: {note}", r.Id);
            }
        });
    }

    public void Answer(string id, string questionId, AnswerInput input, Actor a)
    {
        RequireTeam(a);
        var text = Rules.Text(input.Text, "text", "an answer", 2, 4000);
        _store.Write(d =>
        {
            var r = Find(d, id, a);
            var q = r.Questions.FirstOrDefault(x => x.Id == questionId) ?? throw PortalException.NotFound("That question wasn't found.");
            if (q.AnsweredBy is not null) throw PortalException.Conflict("This question already has an answer.");
            q.Answer = text;
            q.AnsweredAt = Now;
            q.AnsweredBy = "team";
            q.AnsweredByName = a.Name;
            Log(r, a, "Answered a question.");
            _audit.Record(d, a, "question.answered", $"Answered a question from {r.Profile.Name}.", r.Id);
        });
    }

    // ---------------------------------------------------------------- test sign-in service hooks

    public void RecordTestEvent(string clientId, TestEvent evt) => _store.Write(d =>
    {
        var r = d.Requests.FirstOrDefault(x => x.App.ClientId == clientId);
        if (r is null) return;
        evt.At = Now;
        r.TestEvents.Add(evt);
        if (r.TestEvents.Count > 100) r.TestEvents.RemoveRange(0, r.TestEvents.Count - 100);

        var testing = r.Stage(StageKey.Testing);
        if (testing.Status == StageStatus.InProgress && PassedSinceReset(r, "token") && PassedSinceReset(r, "userinfo"))
        {
            SetStatus(r, StageKey.Testing, StageStatus.Done);
            Log(r, Actor.System, "The connection test passed: a full sign-in worked end to end.");
            Refresh(r);
        }
    });

    // ---------------------------------------------------------------- internals

    internal static OnboardingRequest NewRequest(StoreData d, string organisationId, InstitutionProfile profile, DateTimeOffset at)
    {
        var r = new OnboardingRequest { Id = UniqueId(d), OrganisationId = organisationId, CreatedAt = at, Profile = profile };
        foreach (var s in Catalog.Stages) r.Stages[s.Key] = new StageRecord { Stage = s.Key };
        SetStatus(r, StageKey.Request, StageStatus.InProgress, at);
        SetStatus(r, StageKey.Request, StageStatus.Done, at);
        foreach (var k in new[] { StageKey.Documents, StageKey.DataAccess, StageKey.Keys })
            SetStatus(r, k, StageStatus.InProgress, at);
        return r;
    }

    private static void RequireInstitution(Actor a)
    {
        if (!a.IsInstitution) throw new PortalException(403, "Only the institution can change its own setup.");
    }

    private static void RequireTeam(Actor a)
    {
        if (!a.IsTeam) throw new PortalException(403, "Only the onboarding team can do this.");
    }

    /// <summary>Checks access before any input is looked at, so nothing about other organisations' requests leaks through validation messages.</summary>
    private void Authorize(string id, Actor a) => _store.Read(d => Find(d, id, a));

    private void ReconcileDocuments(OnboardingRequest r, Actor a)
    {
        var stage = r.Stage(StageKey.Documents);
        if (stage.Status is StageStatus.Done or StageStatus.Locked) return;
        var required = Catalog.DocumentsFor(r.Profile.Type).Select(x => x.Kind).ToList();
        var complete = required.All(k => r.Documents.Any(x => x.Kind == k && x.Status != DocumentStatus.Returned));
        if (complete)
        {
            stage.Note = null;
            SetStatus(r, StageKey.Documents, StageStatus.WaitingOnTeam);
        }
        else if (stage.Status == StageStatus.WaitingOnTeam)
        {
            SetStatus(r, StageKey.Documents, StageStatus.InProgress);
        }
    }

    private void ResetConnectionTest(OnboardingRequest r, string? reason)
    {
        r.TestResetAt = Now;
        if (r.Stage(StageKey.Testing).Status == StageStatus.Done)
        {
            SetStatus(r, StageKey.Testing, StageStatus.InProgress);
            if (reason is not null) Log(r, Actor.System, reason);
        }
    }

    /// <summary>Unlocks steps whose prerequisites are met, and re-locks go-live if a prerequisite reopened.</summary>
    private void Refresh(OnboardingRequest r)
    {
        if (r.Stage(StageKey.Keys).Status == StageStatus.Done && r.Stage(StageKey.AppSetup).Status == StageStatus.Locked)
            SetStatus(r, StageKey.AppSetup, StageStatus.InProgress);
        if (r.Stage(StageKey.AppSetup).Status == StageStatus.Done && r.Stage(StageKey.Testing).Status == StageStatus.Locked)
            SetStatus(r, StageKey.Testing, StageStatus.InProgress);

        var goLive = r.Stage(StageKey.GoLive);
        var ready = MissingForGoLive(r).Count == 0;
        if (ready && goLive.Status == StageStatus.Locked) SetStatus(r, StageKey.GoLive, StageStatus.InProgress);
        else if (!ready && goLive.Status == StageStatus.InProgress) SetStatus(r, StageKey.GoLive, StageStatus.Locked);
    }

    private static List<string> MissingForGoLive(OnboardingRequest r)
    {
        var missing = new List<string>();
        if (r.Stage(StageKey.Documents).Status != StageStatus.Done) missing.Add("Your documents need to be accepted.");
        if (r.Stage(StageKey.DataAccess).Status != StageStatus.Done) missing.Add("Your data request needs approval.");
        if (r.Stage(StageKey.Testing).Status != StageStatus.Done) missing.Add("Your connection test needs to pass.");
        return missing;
    }

    private static void EnsureNotInGoLive(OnboardingRequest r)
    {
        var s = r.Stage(StageKey.GoLive).Status;
        if (s is StageStatus.WaitingOnTeam or StageStatus.Done)
            throw PortalException.Conflict("Your go-live review is underway, so setup is frozen. Ask the onboarding team if something must change.");
    }

    private bool PassedSinceReset(OnboardingRequest r, string step) =>
        r.TestEvents.Any(e => e.Step == step && e.Ok && (r.TestResetAt is null || e.At >= r.TestResetAt));

    private void SetStatus(OnboardingRequest r, StageKey key, StageStatus status) => SetStatus(r, key, status, Now);

    internal static void SetStatus(OnboardingRequest r, StageKey key, StageStatus status, DateTimeOffset at)
    {
        var s = r.Stages[key];
        if (s.Status == status && s.History.Count > 0) return;
        s.Status = status;
        s.History.Add(new StageTransition { Status = status, At = at });
    }

    private void Log(OnboardingRequest r, Actor who, string text) =>
        r.Timeline.Add(new TimelineEvent { At = Now, Who = who.Display, Text = text });

    /// <summary>Finds a request the actor may see. Other organisations' requests look the same as missing ones.</summary>
    private static OnboardingRequest Find(StoreData d, string id, Actor a)
    {
        var r = d.Requests.FirstOrDefault(x => x.Id == id);
        if (r is null || (!a.IsTeam && r.OrganisationId != a.OrganisationId))
            throw PortalException.NotFound("That connection request wasn't found.");
        return r;
    }

    private static string UniqueId(StoreData d)
    {
        while (true)
        {
            var id = NewId("rq-");
            if (d.Requests.All(r => r.Id != id)) return id;
        }
    }

    internal static string NewId(string prefix) =>
        prefix + new string(Enumerable.Range(0, 10).Select(_ => IdAlphabet[RandomNumberGenerator.GetInt32(IdAlphabet.Length)]).ToArray());

    private void SaveFile(string requestId, string docId, byte[] encrypted) => _store.PutBlob($"{requestId}/{docId}", encrypted);

    private void DeleteFile(string requestId, string docId) => _store.DeleteBlob($"{requestId}/{docId}");

    /// <summary>Keeps letters, digits, spaces, dots, dashes and underscores, and forces the extension to match the real file type.</summary>
    internal static string SafeFileName(string? name, string contentType)
    {
        var baseName = Path.GetFileNameWithoutExtension(Path.GetFileName(name ?? "document"));
        var clean = new string(baseName.Where(c => char.IsLetterOrDigit(c) || c is ' ' or '.' or '-' or '_').ToArray()).Trim(' ', '.');
        if (clean.Length == 0) clean = "document";
        if (clean.Length > 100) clean = clean[..100];
        return clean + contentType switch { "application/pdf" => ".pdf", "image/png" => ".png", _ => ".jpg" };
    }

    /// <summary>Identifies a file by its first bytes, not by its name or the browser's guess.</summary>
    internal static string? SniffType(byte[] c)
    {
        if (c.Length >= 5 && c[0] == 0x25 && c[1] == 0x50 && c[2] == 0x44 && c[3] == 0x46 && c[4] == 0x2D) return "application/pdf";
        if (c.Length >= 8 && c[0] == 0x89 && c[1] == 0x50 && c[2] == 0x4E && c[3] == 0x47 && c[4] == 0x0D && c[5] == 0x0A && c[6] == 0x1A && c[7] == 0x0A) return "image/png";
        if (c.Length >= 3 && c[0] == 0xFF && c[1] == 0xD8 && c[2] == 0xFF) return "image/jpeg";
        return null;
    }

    // ---------------------------------------------------------------- views

    private JsonObject Summary(OnboardingRequest r)
    {
        var current = Catalog.Stages.Where(s => s.Key is not StageKey.Request and not StageKey.Live)
            .Select(s => r.Stages[s.Key]).Where(s => s.Status != StageStatus.Done && s.Status != StageStatus.Locked).ToList();
        return new JsonObject
        {
            ["id"] = r.Id,
            ["name"] = r.Profile.Name,
            ["type"] = r.Profile.Type,
            ["createdAt"] = r.CreatedAt,
            ["liveAt"] = r.LiveAt,
            ["days"] = Math.Round(((r.LiveAt ?? Now) - r.CreatedAt).TotalDays, 1),
            ["done"] = r.Stages.Values.Count(s => s.Status == StageStatus.Done),
            ["total"] = r.Stages.Count,
            ["waitingOnTeam"] = r.Stages.Values.Any(s => s.Status == StageStatus.WaitingOnTeam) || r.Questions.Any(q => q.AnsweredBy is null),
            ["current"] = new JsonArray(current.Select(s => (JsonNode)new JsonObject
            {
                ["stage"] = s.Stage.ToString(), ["title"] = Catalog.Info(s.Stage).Title, ["status"] = s.Status.ToString(),
            }).ToArray()),
        };
    }

    private JsonObject View(OnboardingRequest r)
    {
        var now = Now;
        var stages = new JsonArray();
        foreach (var info in Catalog.Stages)
        {
            var s = r.Stages[info.Key];
            var (inst, team) = TimeSplit(s, now);
            stages.Add(new JsonObject
            {
                ["key"] = info.Key.ToString(), ["track"] = info.Track, ["title"] = info.Title, ["summary"] = info.Summary,
                ["status"] = s.Status.ToString(), ["startedAt"] = s.StartedAt, ["completedAt"] = s.CompletedAt, ["note"] = s.Note,
                ["institutionDays"] = Math.Round(inst, 2), ["teamDays"] = Math.Round(team, 2),
            });
        }

        var docs = new JsonArray(Catalog.DocumentsFor(r.Profile.Type).Select(req =>
        {
            var item = r.Documents.FirstOrDefault(x => x.Kind == req.Kind);
            return (JsonNode)new JsonObject
            {
                ["kind"] = req.Kind, ["label"] = req.Label, ["help"] = req.Help,
                ["item"] = item is null ? null : JsonSerializer.SerializeToNode(item, ViewJson),
            };
        }).ToArray());

        var resetAt = r.TestResetAt;
        var recent = r.TestEvents.Where(e => resetAt is null || e.At >= resetAt).ToList();
        var steps = new JsonArray(TestSteps.Select(step =>
        {
            var last = recent.LastOrDefault(e => e.Step == step);
            var passed = recent.Any(e => e.Step == step && e.Ok);
            return (JsonNode)new JsonObject
            {
                ["step"] = step,
                ["state"] = last is { Ok: false } ? "failed" : passed ? "passed" : "waiting",
                ["message"] = last?.Message, ["fix"] = last is { Ok: false } ? last.Fix : null,
            };
        }).ToArray());

        var accessPreview = Rules.PreviewAccess(r.Profile.Type, r.DataAccess.Claims, r.DataAccess.AuthMethods);

        return new JsonObject
        {
            ["id"] = r.Id,
            ["organisationId"] = r.OrganisationId,
            ["createdAt"] = r.CreatedAt,
            ["liveAt"] = r.LiveAt,
            ["day"] = (int)Math.Floor(((r.LiveAt ?? now) - r.CreatedAt).TotalDays) + 1,
            ["profile"] = JsonSerializer.SerializeToNode(r.Profile, ViewJson),
            ["stages"] = stages,
            ["next"] = NextStep(r),
            ["documents"] = docs,
            ["dataAccess"] = new JsonObject
            {
                ["claims"] = new JsonArray(r.DataAccess.Claims.Select(c => (JsonNode)c!).ToArray()),
                ["authMethods"] = new JsonArray(r.DataAccess.AuthMethods.Select(c => (JsonNode)c!).ToArray()),
                ["purpose"] = r.DataAccess.Purpose,
                ["decision"] = r.DataAccess.Decision.ToString(),
                ["reasons"] = new JsonArray(r.DataAccess.ReviewReasons.Select(c => (JsonNode)c!).ToArray()),
                ["note"] = r.DataAccess.Note,
                ["wouldAutoApprove"] = accessPreview.AutoApproved,
            },
            ["keys"] = new JsonObject
            {
                ["publicJwk"] = r.Keys.PublicJwk is null ? null : JsonNode.Parse(r.Keys.PublicJwk.ToJson()),
                ["kid"] = r.Keys.PublicJwk?.Kid,
                ["certificateSubject"] = r.Keys.CertificateSubject,
                ["certificateNotAfter"] = r.Keys.CertificateNotAfter,
                ["submittedAt"] = r.Keys.SubmittedAt,
            },
            ["app"] = new JsonObject
            {
                ["clientId"] = r.App.ClientId,
                ["appName"] = r.App.AppName,
                ["redirectUris"] = new JsonArray(r.App.RedirectUris.Select(u => (JsonNode)u!).ToArray()),
                ["encryption"] = r.App.EncryptionJwk is not null,
                ["encryptionPublicJwk"] = r.App.EncryptionJwk is null ? null : JsonNode.Parse(r.App.EncryptionJwk.ToJson()),
                ["registeredAt"] = r.App.RegisteredAt,
            },
            ["connection"] = new JsonObject
            {
                ["steps"] = steps,
                ["events"] = new JsonArray(r.TestEvents.AsEnumerable().Reverse().Take(30)
                    .Select(e => JsonSerializer.SerializeToNode(e, ViewJson)).ToArray()),
                ["resetAt"] = r.TestResetAt,
            },
            ["goLive"] = new JsonObject
            {
                ["requestedAt"] = r.GoLive.RequestedAt,
                ["securityContactEmail"] = r.GoLive.SecurityContactEmail,
                ["productionRedirectUris"] = new JsonArray(r.GoLive.ProductionRedirectUris.Select(u => (JsonNode)u!).ToArray()),
                ["missing"] = new JsonArray(MissingForGoLive(r).Select(m => (JsonNode)m!).ToArray()),
            },
            ["questions"] = new JsonArray(r.Questions.AsEnumerable().Reverse().Select(q => JsonSerializer.SerializeToNode(q, ViewJson)).ToArray()),
            ["timeline"] = new JsonArray(r.Timeline.AsEnumerable().Reverse().Select(t => JsonSerializer.SerializeToNode(t, ViewJson)).ToArray()),
            ["returnedCount"] = r.ReturnedCount,
        };
    }

    /// <summary>The single most useful thing to show the institution next.</summary>
    private static JsonObject NextStep(OnboardingRequest r)
    {
        JsonObject Step(StageKey? key, string kind, string text) =>
            new() { ["stage"] = key?.ToString(), ["kind"] = kind, ["text"] = text };

        if (r.LiveAt is not null) return Step(StageKey.Live, "done", "You're live. Production access is set up.");
        var order = new[] { StageKey.Documents, StageKey.DataAccess, StageKey.Keys, StageKey.AppSetup, StageKey.Testing, StageKey.GoLive };
        foreach (var k in order.Where(k => r.Stages[k].Status == StageStatus.Returned))
            return Step(k, "returned", $"{Catalog.Info(k).Title}: the onboarding team asked for a change.");
        foreach (var k in order.Where(k => r.Stages[k].Status == StageStatus.InProgress))
        {
            var text = k switch
            {
                StageKey.Documents => DocumentsHint(r),
                StageKey.DataAccess => "Choose the details you need and how people will sign in.",
                StageKey.Keys => "Create your signing keys. It takes about a minute.",
                StageKey.AppSetup => "Register your test app's return address.",
                StageKey.Testing => "Run one full test sign-in from your app.",
                StageKey.GoLive => "Everything's ready. Ask for your go-live review.",
                _ => Catalog.Info(k).Title,
            };
            return Step(k, "todo", text);
        }
        var waiting = order.Where(k => r.Stages[k].Status == StageStatus.WaitingOnTeam).Select(k => (StageKey?)k).FirstOrDefault();
        return Step(waiting, "waiting", "Nothing needed from you right now. The onboarding team is reviewing your request.");
    }

    private static string DocumentsHint(OnboardingRequest r)
    {
        var missing = Catalog.DocumentsFor(r.Profile.Type).Where(req => r.Documents.All(x => x.Kind != req.Kind)).ToList();
        return missing.Count switch
        {
            0 => "Check your documents.",
            1 => $"Upload your {missing[0].Label}.",
            _ => $"Upload {missing.Count} documents, starting with your {missing[0].Label}.",
        };
    }

    /// <summary>Splits time spent in a step into the institution's turn and the onboarding team's turn, in days.</summary>
    internal static (double institution, double team) TimeSplit(StageRecord s, DateTimeOffset now)
    {
        double inst = 0, team = 0;
        for (var i = 0; i < s.History.Count; i++)
        {
            var t = s.History[i];
            if (t.Status is StageStatus.Done or StageStatus.Locked) continue;
            var end = i + 1 < s.History.Count ? s.History[i + 1].At : now;
            var days = Math.Max(0, (end - t.At).TotalDays);
            if (t.Status == StageStatus.WaitingOnTeam) team += days; else inst += days;
        }
        return (inst, team);
    }

    private JsonArray BuildQueue(StoreData d)
    {
        var items = new List<(DateTimeOffset since, JsonObject item)>();
        foreach (var r in d.Requests)
        {
            JsonObject Item(string kind, DateTimeOffset since, string title, JsonNode? details = null, string? questionId = null) => new()
            {
                ["kind"] = kind, ["requestId"] = r.Id, ["institution"] = r.Profile.Name, ["type"] = r.Profile.Type,
                ["since"] = since, ["title"] = title, ["details"] = details, ["questionId"] = questionId,
            };
            DateTimeOffset Since(StageKey k) => r.Stages[k].History.LastOrDefault()?.At ?? r.CreatedAt;

            if (r.Stages[StageKey.Documents].Status == StageStatus.WaitingOnTeam)
                items.Add((Since(StageKey.Documents), Item("documents", Since(StageKey.Documents), "Review documents",
                    new JsonArray(r.Documents.Select(x => (JsonNode)new JsonObject
                    {
                        ["id"] = x.Id, ["kind"] = x.Kind, ["fileName"] = x.FileName, ["size"] = x.Size, ["sha256"] = x.Sha256,
                        ["label"] = Catalog.Documents.FirstOrDefault(c => c.Kind == x.Kind)?.Label ?? x.Kind,
                    }).ToArray()))));
            if (r.Stages[StageKey.DataAccess].Status == StageStatus.WaitingOnTeam)
                items.Add((Since(StageKey.DataAccess), Item("dataAccess", Since(StageKey.DataAccess), "Review data request", new JsonObject
                {
                    ["claims"] = new JsonArray(r.DataAccess.Claims.Select(c => (JsonNode)(Catalog.Claims.First(x => x.Key == c).Label)!).ToArray()),
                    ["methods"] = new JsonArray(r.DataAccess.AuthMethods.Select(c => (JsonNode)(Catalog.AuthMethods.First(x => x.Key == c).Label)!).ToArray()),
                    ["purpose"] = r.DataAccess.Purpose,
                    ["reasons"] = new JsonArray(r.DataAccess.ReviewReasons.Select(c => (JsonNode)c!).ToArray()),
                })));
            if (r.Stages[StageKey.GoLive].Status == StageStatus.WaitingOnTeam)
                items.Add((Since(StageKey.GoLive), Item("goLive", Since(StageKey.GoLive), "Approve go-live", new JsonObject
                {
                    ["securityContactEmail"] = r.GoLive.SecurityContactEmail,
                    ["productionRedirectUris"] = new JsonArray(r.GoLive.ProductionRedirectUris.Select(u => (JsonNode)u!).ToArray()),
                    ["returnedCount"] = r.ReturnedCount,
                })));
            foreach (var q in r.Questions.Where(q => q.AnsweredBy is null))
                items.Add((q.AskedAt, Item("question", q.AskedAt, "Answer a question", new JsonObject
                {
                    ["text"] = q.Text, ["askedBy"] = q.AskedBy, ["stage"] = q.Stage is null ? null : Catalog.Info(q.Stage.Value).Title,
                }, q.Id)));
        }
        return new JsonArray(items.OrderBy(i => i.since).Select(i => (JsonNode)i.item).ToArray());
    }
}
