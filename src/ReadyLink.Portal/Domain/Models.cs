using System.Text.Json.Serialization;
using ReadyLink.Connector.Jose;

namespace ReadyLink.Portal.Domain;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum StageKey { Request, Documents, DataAccess, Keys, AppSetup, Testing, GoLive, Live }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum StageStatus
{
    /// <summary>Not available yet: an earlier step must finish first.</summary>
    Locked,
    /// <summary>The institution's turn.</summary>
    InProgress,
    /// <summary>Submitted; a person on the onboarding team must act.</summary>
    WaitingOnTeam,
    /// <summary>Sent back to the institution with a note. Also the institution's turn.</summary>
    Returned,
    Done,
}

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum DocumentStatus { Received, Accepted, Returned }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum AccessDecision { None, AutoApproved, NeedsReview, Approved, Returned }

public static class Roles
{
    public const string Institution = "institution";
    public const string Reviewer = "reviewer";
    public const string Admin = "admin";

    public static readonly string[] All = { Institution, Reviewer, Admin };
    public static bool IsTeam(string? role) => role is Reviewer or Admin;
}

// ------------------------------------------------------------------ accounts

public sealed class UserAccount
{
    public string Id { get; set; } = "";
    public string Email { get; set; } = "";
    public string NormalizedEmail { get; set; } = "";
    public string Name { get; set; } = "";
    public string Role { get; set; } = Roles.Institution;
    public string? OrganisationId { get; set; }
    /// <summary>The person who registered the organisation; can invite colleagues.</summary>
    public bool IsOwner { get; set; }
    public string PasswordHash { get; set; } = "";
    /// <summary>Changes on password change, disable or "sign out everywhere", ending every session.</summary>
    public string SecurityStamp { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? LastSignInAt { get; set; }
    /// <summary>Failed passwords and failed sign-in codes, together. Five in a row lock the account.</summary>
    public int FailedSignIns { get; set; }
    public DateTimeOffset? LockedUntil { get; set; }
    public bool Disabled { get; set; }

    // Two-step sign-in (TOTP, RFC 6238). Secrets are encrypted with Data Protection; recovery codes are stored as SHA-256 hashes.
    public bool TwoFactorEnabled { get; set; }
    public string? TotpSecret { get; set; }
    public string? PendingTotpSecret { get; set; }
    /// <summary>The last 30-second step a code was accepted for, so a code can't be used twice.</summary>
    public long TotpLastStep { get; set; }
    public List<string> RecoveryCodeHashes { get; set; } = new();
}

public sealed class Organisation
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Type { get; set; } = "Bank";
    /// <summary>The NBE register entry this organisation was chosen from, if any.</summary>
    public string? RegisterId { get; set; }
    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>A single-use link for joining (invite) or setting a new password (reset). Only a hash of the token is stored.</summary>
public sealed class AccountToken
{
    public string Id { get; set; } = "";
    public string Purpose { get; set; } = "invite";
    public string TokenHash { get; set; } = "";
    public string Role { get; set; } = Roles.Institution;
    public string? OrganisationId { get; set; }
    public string? UserId { get; set; }
    public string? Email { get; set; }
    public string? Name { get; set; }
    public string CreatedBy { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset ExpiresAt { get; set; }
    public DateTimeOffset? UsedAt { get; set; }
}

public sealed class AuditEntry
{
    public DateTimeOffset At { get; set; }
    public string? UserId { get; set; }
    public string? UserEmail { get; set; }
    public string? Role { get; set; }
    public string? OrganisationId { get; set; }
    public string? Ip { get; set; }
    public string Action { get; set; } = "";
    public bool Success { get; set; } = true;
    public string? Target { get; set; }
    public string Detail { get; set; } = "";
}

// ------------------------------------------------------------------ onboarding

public sealed class StageTransition
{
    public StageStatus Status { get; set; }
    public DateTimeOffset At { get; set; }
}

public sealed class StageRecord
{
    public StageKey Stage { get; set; }
    public StageStatus Status { get; set; } = StageStatus.Locked;
    public List<StageTransition> History { get; set; } = new();
    public string? Note { get; set; }

    public DateTimeOffset? StartedAt => History.FirstOrDefault(h => h.Status != StageStatus.Locked)?.At;
    public DateTimeOffset? CompletedAt => Status == StageStatus.Done ? History.LastOrDefault()?.At : null;
}

public sealed class InstitutionProfile
{
    public string Name { get; set; } = "";
    public string Type { get; set; } = "Bank";
    public string UseCase { get; set; } = "";
    public string ContactName { get; set; } = "";
    public string ContactEmail { get; set; } = "";
    public string TechContactName { get; set; } = "";
    public string TechContactEmail { get; set; } = "";
    public string Stack { get; set; } = "dotnet";

    // What FaydaVerse's partner portal asks for. Optional here; shown in the registration details.
    public string? TechContactPhone { get; set; }
    public string? LegalContactName { get; set; }
    public string? LegalContactPhone { get; set; }
    public string? RegistrationNumber { get; set; }
    public string? TaxId { get; set; }
    public string? LegislationNumber { get; set; }
    public string? Website { get; set; }
    public string? Address { get; set; }
    public string? Description { get; set; }
}

public sealed class DocumentItem
{
    public string Id { get; set; } = "";
    public string Kind { get; set; } = "";
    public string FileName { get; set; } = "";
    public long Size { get; set; }
    public string ContentType { get; set; } = "";
    public DateTimeOffset UploadedAt { get; set; }
    public string? UploadedBy { get; set; }
    public DocumentStatus Status { get; set; } = DocumentStatus.Received;
    public string? Note { get; set; }
    /// <summary>SHA-256 of the original file, so a reviewer can confirm what they opened is what was sent.</summary>
    public string? Sha256 { get; set; }
}

public sealed class DataAccessRequest
{
    public List<string> Claims { get; set; } = new();
    public List<string> AuthMethods { get; set; } = new();
    public string Purpose { get; set; } = "";
    public AccessDecision Decision { get; set; } = AccessDecision.None;
    public List<string> ReviewReasons { get; set; } = new();
    public string? Note { get; set; }
}

public sealed class KeySetup
{
    public RsaJwk? PublicJwk { get; set; }
    public string? CertificateSubject { get; set; }
    public DateTimeOffset? CertificateNotAfter { get; set; }
    public DateTimeOffset? SubmittedAt { get; set; }
}

public sealed class AppSetup
{
    public string? ClientId { get; set; }
    public string AppName { get; set; } = "";
    public List<string> RedirectUris { get; set; } = new();
    public RsaJwk? EncryptionJwk { get; set; }
    public DateTimeOffset? RegisteredAt { get; set; }
}

public sealed class TestEvent
{
    public DateTimeOffset At { get; set; }
    public string Step { get; set; } = "";
    public bool Ok { get; set; }
    public string? Code { get; set; }
    public string Message { get; set; } = "";
    public string? Fix { get; set; }
}

public sealed class Question
{
    public string Id { get; set; } = "";
    public string Text { get; set; } = "";
    public StageKey? Stage { get; set; }
    public string? AskedBy { get; set; }
    public DateTimeOffset AskedAt { get; set; }
    public string? Answer { get; set; }
    public DateTimeOffset? AnsweredAt { get; set; }
    /// <summary>"hub" when a help article resolved it, "team" when a person answered.</summary>
    public string? AnsweredBy { get; set; }
    public string? AnsweredByName { get; set; }
    public string? ArticleId { get; set; }
}

public sealed class TimelineEvent
{
    public DateTimeOffset At { get; set; }
    public string Who { get; set; } = "";
    public string Text { get; set; } = "";
}

public sealed class GoLiveRequest
{
    public DateTimeOffset? RequestedAt { get; set; }
    public string SecurityContactEmail { get; set; } = "";
    public List<string> ProductionRedirectUris { get; set; } = new();
}

public sealed class OnboardingRequest
{
    public string Id { get; set; } = "";
    public string OrganisationId { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public DateTimeOffset? LiveAt { get; set; }
    public InstitutionProfile Profile { get; set; } = new();
    public Dictionary<StageKey, StageRecord> Stages { get; set; } = new();
    public List<DocumentItem> Documents { get; set; } = new();
    public DataAccessRequest DataAccess { get; set; } = new();
    public KeySetup Keys { get; set; } = new();
    public AppSetup App { get; set; } = new();
    public GoLiveRequest GoLive { get; set; } = new();
    public List<TestEvent> TestEvents { get; set; } = new();
    public List<Question> Questions { get; set; } = new();
    public List<TimelineEvent> Timeline { get; set; } = new();

    /// <summary>How many times anything was sent back for changes. Zero means "complete the first time".</summary>
    public int ReturnedCount { get; set; }

    /// <summary>Configuration changes reset the connection test; only events after this count.</summary>
    public DateTimeOffset? TestResetAt { get; set; }

    /// <summary>Client IDs issued by Fayda for this institution, by environment ("sandbox", "production").</summary>
    public Dictionary<string, IntegrationCredential> Credentials { get; set; } = new();

    public StageRecord Stage(StageKey key) => Stages[key];
}

// ------------------------------------------------------------------ real Fayda integration

/// <summary>A real Fayda sign-in environment (eSignet), configured by an administrator.</summary>
public sealed class FaydaEnvironment
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Issuer { get; set; } = "";
    /// <summary>Shown to institutions. Only possible after a passing check of the current issuer.</summary>
    public bool Enabled { get; set; }
    public DateTimeOffset? UpdatedAt { get; set; }
    public string? UpdatedBy { get; set; }
    public EnvironmentCheck? LastCheck { get; set; }

    /// <summary>ReadyLink's own client in this environment, for a real sign-in test by an administrator.</summary>
    public string? TestClientId { get; set; }
    /// <summary>ReadyLink's private signing key for that client, encrypted with Data Protection.</summary>
    public string? TestSigningKey { get; set; }
    public SignInTest? LastSignInTest { get; set; }
}

/// <summary>A read-only key for another system (such as FaydaVerse's partner portal) to pull exports. Only its hash is kept.</summary>
public sealed class ExportToken
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Hash { get; set; } = "";
    /// <summary>The first characters, so people can tell tokens apart.</summary>
    public string Prefix { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; }
    public string CreatedBy { get; set; } = "";
    public DateTimeOffset? LastUsedAt { get; set; }
    public DateTimeOffset? RevokedAt { get; set; }
}

/// <summary>The outcome of a real sign-in test. Only the names of the details returned are kept, never their values.</summary>
public sealed class SignInTest
{
    public DateTimeOffset At { get; set; }
    public bool Ok { get; set; }
    public string Detail { get; set; } = "";
    public List<string> Claims { get; set; } = new();
    public string? Acr { get; set; }
    public int Milliseconds { get; set; }
    public string By { get; set; } = "";
}

public sealed class EnvironmentCheck
{
    public DateTimeOffset At { get; set; }
    public string Issuer { get; set; } = "";
    public bool Ok { get; set; }
    public int Milliseconds { get; set; }
    public List<CheckItem> Items { get; set; } = new();
    public DiscoverySummary? Discovery { get; set; }
}

public sealed class CheckItem
{
    public string Name { get; set; } = "";
    /// <summary>"pass", "warn" or "fail".</summary>
    public string Result { get; set; } = "pass";
    public string Detail { get; set; } = "";
}

/// <summary>What a Fayda environment publishes in its discovery document.</summary>
public sealed class DiscoverySummary
{
    public string Issuer { get; set; } = "";
    public string AuthorizationEndpoint { get; set; } = "";
    public string TokenEndpoint { get; set; } = "";
    public string UserinfoEndpoint { get; set; } = "";
    public string JwksUri { get; set; } = "";
    public string? ParEndpoint { get; set; }
    public List<string> Scopes { get; set; } = new();
    public List<string> Claims { get; set; } = new();
    public List<string> AcrValues { get; set; } = new();
    public List<string> ClaimsLocales { get; set; } = new();
    public List<string> UiLocales { get; set; } = new();
    public List<string> UserinfoEncryptionAlgs { get; set; } = new();
    public List<string> UserinfoEncryptionEncs { get; set; } = new();
    public bool DpopSupported { get; set; }
    public int SigningKeys { get; set; }
}

public sealed class IntegrationCredential
{
    public string ClientId { get; set; } = "";
    public DateTimeOffset IssuedAt { get; set; }
    public string IssuedBy { get; set; } = "";
    public string? Note { get; set; }
}
