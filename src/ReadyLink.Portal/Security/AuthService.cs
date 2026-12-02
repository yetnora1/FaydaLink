using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Data;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Services;

namespace ReadyLink.Portal.Security;

public sealed record SignUpInput(string? Name, string? Email, string? Password, string? RegisterId, string? OrganisationName,
    string? OrganisationType, string? UseCase, string? TechContactName, string? TechContactEmail, string? Stack);
public sealed record SignInInput(string? Email, string? Password);
public sealed record InviteInput(string? Email, string? Name, string? Role);
public sealed record AcceptInviteInput(string? Token, string? Name, string? Email, string? Password);
public sealed record ResetPasswordInput(string? Token, string? Password);
public sealed record ChangePasswordInput(string? CurrentPassword, string? NewPassword);
public sealed record CodeInput(string? Code);
public sealed record DisableTwoFactorInput(string? Password, string? Code);

/// <summary>What happens after a correct password: "done", "verify" (enter a code) or "setup" (set up two-step sign-in first).</summary>
public sealed record SignInOutcome(UserAccount User, string Next);

/// <summary>
/// Accounts and sessions. Institutions register once per organisation (licensed institutions are picked from the NBE register);
/// colleagues and onboarding-team members join through single-use invite links; administrators issue reset links.
/// </summary>
public sealed class AuthService
{
    public const int MaxFailedSignIns = 5;
    public static readonly TimeSpan LockoutTime = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan InviteLifetime = TimeSpan.FromDays(3);
    public static readonly TimeSpan ResetLifetime = TimeSpan.FromHours(24);
    public static readonly TimeSpan SessionMaxAge = TimeSpan.FromHours(12);

    private readonly Store _store;
    private readonly PasswordHasher _hasher;
    private readonly TimeProvider _time;
    private readonly AuditLog _audit;
    private readonly InstitutionRegister _register;
    private readonly SecurityOptions _options;
    private readonly IDataProtector _totpSecrets;
    private readonly ITimeLimitedDataProtector _tickets;

    public AuthService(Store store, PasswordHasher hasher, TimeProvider time, AuditLog audit, InstitutionRegister register,
        SecurityOptions options, IDataProtectionProvider protection)
    {
        _store = store;
        _hasher = hasher;
        _time = time;
        _audit = audit;
        _register = register;
        _options = options;
        _totpSecrets = protection.CreateProtector("ReadyLink.TotpSecrets.v1");
        _tickets = protection.CreateProtector("ReadyLink.SignInTicket.v1").ToTimeLimitedDataProtector();
    }

    public static readonly TimeSpan TicketLifetime = TimeSpan.FromMinutes(10);

    /// <summary>Onboarding reviewers and administrators always use two-step sign-in; institutions may turn it on.</summary>
    public bool RequiresTwoFactor(UserAccount u) => u.TwoFactorEnabled || (Roles.IsTeam(u.Role) && _options.RequireTwoFactorForTeam);

    private DateTimeOffset Now => _time.GetUtcNow();

    public static string Normalize(string email) => email.Trim().ToLowerInvariant();

    // ---------------------------------------------------------------- sign-up and sign-in

    public (UserAccount User, string RequestId) SignUp(SignUpInput i)
    {
        var name = Rules.Text(i.Name, "name", "your name", 2, 120);
        var email = Rules.Email(i.Email, "email", "your work email");
        PasswordPolicy.Check(i.Password, email);
        string orgName, orgType;
        string? registerId = null;
        if (!string.IsNullOrWhiteSpace(i.RegisterId))
        {
            var entry = _register.Find(i.RegisterId) ?? throw PortalException.Invalid("Choose your institution from the list.", "registerId");
            (orgName, orgType, registerId) = (entry.Name, entry.Type, entry.Id);
        }
        else
        {
            orgType = Rules.OneOf(i.OrganisationType, Catalog.InstitutionTypes, "organisationType", "what kind of organisation you are");
            if (Catalog.LicensedTypes.Contains(orgType))
                throw PortalException.Invalid("Institutions licensed by the National Bank of Ethiopia are chosen from the register. Search for yours by name.", "registerId");
            orgName = Rules.Text(i.OrganisationName, "organisationName", "your organisation's name", 2, 120);
            if (_register.FindByName(orgName) is { } match)
                throw PortalException.Invalid($"{match.Name} is on the NBE register. Choose it from the list instead.", "organisationName");
        }
        var useCase = Rules.Text(i.UseCase, "useCase", "what you'll use Fayda for", 10, 1000);
        var techName = Rules.Text(i.TechContactName, "techContactName", "a technical contact name", 2, 120);
        var techEmail = Rules.Email(i.TechContactEmail, "techContactEmail", "a technical contact email");
        var stack = Rules.OneOf(i.Stack, Catalog.Stacks, "stack", "what your team builds with");
        var hash = _hasher.Hash(i.Password!); // slow on purpose; done before taking the store lock

        return _store.Write(d =>
        {
            var now = Now;
            if (d.Users.Any(u => u.NormalizedEmail == Normalize(email)))
                throw new PortalException(409, "An account with this email already exists. Sign in instead.", "email");
            if (registerId is not null && d.Organisations.Any(o => o.RegisterId == registerId))
                throw new PortalException(409, $"{orgName} already has an account on ReadyLink. Ask a colleague who uses it to invite you.", "registerId");
            if (registerId is null && d.Organisations.Any(o => InstitutionRegister.Normalise(o.Name) == InstitutionRegister.Normalise(orgName)))
                throw new PortalException(409, $"{orgName} already has an account on ReadyLink. Ask a colleague who uses it to invite you.", "organisationName");

            var org = new Organisation { Id = OnboardingService.NewId("org-"), Name = orgName, Type = orgType, RegisterId = registerId, CreatedAt = now };
            var user = new UserAccount
            {
                Id = OnboardingService.NewId("usr-"), Email = email, NormalizedEmail = Normalize(email), Name = name, Role = Roles.Institution,
                OrganisationId = org.Id, IsOwner = true, PasswordHash = hash, SecurityStamp = NewStamp(), CreatedAt = now,
            };
            var request = OnboardingService.NewRequest(d, org.Id, new InstitutionProfile
            {
                Name = orgName, Type = orgType, UseCase = useCase, ContactName = name, ContactEmail = email,
                TechContactName = techName, TechContactEmail = techEmail, Stack = stack,
            }, now);
            request.Timeline.Add(new TimelineEvent { At = now, Who = name, Text = "Created the account and started the connection." });
            d.Organisations.Add(org);
            d.Users.Add(user);
            d.Requests.Add(request);
            _audit.Record(d, Actor.From(user), "account.signup", $"Created an account for {orgName} and started a connection.", org.Name);
            return (user, request.Id);
        });
    }

    public SignInOutcome SignIn(SignInInput i)
    {
        var email = Normalize(i.Email ?? "");
        var password = i.Password ?? "";
        if (email.Length == 0) throw PortalException.Invalid("Enter your email.", "email");
        if (password.Length == 0) throw PortalException.Invalid("Enter your password.", "password");

        var user = _store.Read(d => d.Users.FirstOrDefault(u => u.NormalizedEmail == email));
        var now = Now;
        if (user?.LockedUntil is { } until && until > now)
        {
            _audit.Write(Actor.From(user), "account.signin_blocked", "Sign-in refused: the account is locked after failed attempts.", success: false);
            throw new PortalException(429, $"Too many failed attempts. Try again after {until:HH:mm} UTC, or ask an administrator for a reset link.");
        }

        // Always run the hash, so a missing account takes as long to reject as a wrong password.
        var passwordOk = _hasher.Verify(password, user?.PasswordHash ?? _hasher.DummyHash);
        if (user is null || !passwordOk)
        {
            if (user is null)
                _audit.Write(null, "account.signin_failed", "Sign-in failed: no account with this email.", success: false, email: email);
            else
                _store.Write(d =>
                {
                    var u = d.Users.First(x => x.Id == user.Id);
                    u.FailedSignIns++;
                    if (u.FailedSignIns >= MaxFailedSignIns)
                    {
                        u.LockedUntil = now + LockoutTime;
                        u.FailedSignIns = 0;
                        _audit.Record(d, Actor.From(u), "account.locked", $"Locked for {LockoutTime.TotalMinutes:0} minutes after {MaxFailedSignIns} failed sign-ins.", success: false);
                    }
                    else _audit.Record(d, Actor.From(u), "account.signin_failed", "Sign-in failed: wrong password.", success: false);
                });
            throw PortalException.Invalid("That email and password don't match. Check them and try again.");
        }
        if (user.Disabled)
        {
            _audit.Write(Actor.From(user), "account.signin_blocked", "Sign-in refused: the account is turned off.", success: false);
            throw new PortalException(403, "This account is turned off. Contact the onboarding team.");
        }

        var upgraded = _hasher.NeedsUpgrade(user.PasswordHash) ? _hasher.Hash(password) : null;
        if (upgraded is not null) _store.Write(d => { d.Users.First(x => x.Id == user.Id).PasswordHash = upgraded; });
        if (!RequiresTwoFactor(user)) return new SignInOutcome(CompleteSignIn(user.Id, "Signed in."), "done");

        // The failure count is not reset here: wrong codes after a right password still count towards the lockout.
        _audit.Write(Actor.From(user), "account.signin_password", "Password accepted; waiting for the sign-in code.");
        return new SignInOutcome(user, user.TwoFactorEnabled ? "verify" : "setup");
    }

    /// <summary>Records a finished sign-in: clears failures, stamps the time, audits it.</summary>
    public UserAccount CompleteSignIn(string userId, string detail) => _store.Write(d =>
    {
        var u = d.Users.First(x => x.Id == userId);
        u.FailedSignIns = 0;
        u.LockedUntil = null;
        u.LastSignInAt = Now;
        _audit.Record(d, Actor.From(u), "account.signin", detail);
        return u;
    });

    // ---------------------------------------------------------------- two-step sign-in

    /// <summary>A short-lived, encrypted note that the password step passed, held in an HttpOnly cookie until the code step.</summary>
    public string IssueTicket(UserAccount u) => _tickets.Protect($"{u.Id}|{u.SecurityStamp}", TicketLifetime);

    public UserAccount ReadTicket(string? ticket)
    {
        var expired = new PortalException(401, "Your sign-in timed out. Please enter your email and password again.");
        if (string.IsNullOrEmpty(ticket)) throw expired;
        string payload;
        try { payload = _tickets.Unprotect(ticket); }
        catch (System.Security.Cryptography.CryptographicException) { throw expired; }
        var parts = payload.Split('|');
        var user = _store.Read(d => d.Users.FirstOrDefault(u => u.Id == parts[0]));
        if (user is null || user.Disabled || parts.Length != 2 || user.SecurityStamp != parts[1]) throw expired;
        if (user.LockedUntil is { } until && until > Now)
            throw new PortalException(429, $"Too many failed attempts. Try again after {until:HH:mm} UTC, or ask an administrator for help.");
        return user;
    }

    /// <summary>Starts setting up an authenticator app: a new secret, kept encrypted until a code from it is confirmed.</summary>
    public JsonObject BeginSetup(string userId)
    {
        var secret = Totp.NewSecret();
        var email = _store.Write(d =>
        {
            var u = d.Users.First(x => x.Id == userId);
            if (u.TwoFactorEnabled) throw PortalException.Conflict("Two-step sign-in is already on.");
            u.PendingTotpSecret = _totpSecrets.Protect(Totp.Base32Encode(secret));
            return u.Email;
        });
        var key = Totp.Base32Encode(secret);
        return new JsonObject
        {
            ["key"] = string.Join(' ', Enumerable.Range(0, (key.Length + 3) / 4).Select(i => key.Substring(i * 4, Math.Min(4, key.Length - i * 4)))),
            ["uri"] = Totp.AuthenticatorUri("ReadyLink", email, secret),
        };
    }

    /// <summary>Turns two-step sign-in on once a code from the new app checks out. Returns the recovery codes, shown once.</summary>
    public List<string> ConfirmSetup(string userId, string? code)
    {
        var pending = _store.Read(d => d.Users.First(x => x.Id == userId).PendingTotpSecret)
            ?? throw PortalException.Conflict("Start the setup again: there's no authenticator waiting to be confirmed.");
        var secret = Totp.Base32Decode(_totpSecrets.Unprotect(pending));
        var step = Totp.Match(secret, code, Now, 0);
        if (step is null)
        {
            CountFailedCode(userId);
            throw PortalException.Invalid("That code isn't right. Use the newest code in your app, and check your phone sets its time automatically.", "code");
        }
        var codes = Totp.NewRecoveryCodes();
        _store.Write(d =>
        {
            var u = d.Users.First(x => x.Id == userId);
            u.TotpSecret = pending;
            u.PendingTotpSecret = null;
            u.TwoFactorEnabled = true;
            u.TotpLastStep = step.Value;
            u.RecoveryCodeHashes = codes.Select(Totp.HashRecoveryCode).ToList();
            _audit.Record(d, Actor.From(u), "account.2fa_enabled", "Turned on two-step sign-in and received 10 recovery codes.");
        });
        return codes;
    }

    /// <summary>Checks a code from the authenticator app, or a single-use recovery code.</summary>
    public void VerifySecondFactor(string userId, string? code)
    {
        var ok = _store.Write(d =>
        {
            var u = d.Users.First(x => x.Id == userId);
            if (!u.TwoFactorEnabled || u.TotpSecret is null) return false;
            if (Totp.LooksLikeRecoveryCode(code))
            {
                var hash = Totp.HashRecoveryCode(code!);
                if (!u.RecoveryCodeHashes.Remove(hash)) return false;
                _audit.Record(d, Actor.From(u), "account.recovery_code_used", $"Signed in with a recovery code. {u.RecoveryCodeHashes.Count} left.");
                return true;
            }
            var step = Totp.Match(Totp.Base32Decode(_totpSecrets.Unprotect(u.TotpSecret)), code, Now, u.TotpLastStep);
            if (step is null) return false;
            u.TotpLastStep = step.Value;
            return true;
        });
        if (!ok)
        {
            CountFailedCode(userId);
            throw PortalException.Invalid("That code isn't right. Use the newest code in your app, or one of your recovery codes.", "code");
        }
    }

    private void CountFailedCode(string userId) => _store.Write(d =>
    {
        var u = d.Users.First(x => x.Id == userId);
        u.FailedSignIns++;
        if (u.FailedSignIns >= MaxFailedSignIns)
        {
            u.LockedUntil = Now + LockoutTime;
            u.FailedSignIns = 0;
            _audit.Record(d, Actor.From(u), "account.locked", $"Locked for {LockoutTime.TotalMinutes:0} minutes after {MaxFailedSignIns} failed attempts.", success: false);
        }
        else _audit.Record(d, Actor.From(u), "account.code_failed", "A sign-in code was wrong.", success: false);
    });

    public List<string> RegenerateRecoveryCodes(Actor a, string? code)
    {
        VerifySecondFactor(a.Id, code);
        var codes = Totp.NewRecoveryCodes();
        _store.Write(d =>
        {
            var u = d.Users.First(x => x.Id == a.Id);
            u.RecoveryCodeHashes = codes.Select(Totp.HashRecoveryCode).ToList();
            _audit.Record(d, a, "account.recovery_codes_renewed", "Made new recovery codes; the old ones no longer work.");
        });
        return codes;
    }

    /// <summary>Institution users may turn two-step sign-in off with their password and a code. The onboarding team can't.</summary>
    public void DisableTwoFactor(Actor a, DisableTwoFactorInput i)
    {
        var user = _store.Read(d => d.Users.First(x => x.Id == a.Id));
        if (Roles.IsTeam(user.Role) && _options.RequireTwoFactorForTeam)
            throw new PortalException(403, "The onboarding team must keep two-step sign-in on.");
        if (!_hasher.Verify(i.Password ?? "", user.PasswordHash)) throw PortalException.Invalid("Your password isn't right.", "password");
        VerifySecondFactor(a.Id, i.Code);
        _store.Write(d =>
        {
            var u = d.Users.First(x => x.Id == a.Id);
            ClearTwoFactor(u);
            _audit.Record(d, a, "account.2fa_disabled", "Turned off two-step sign-in.");
        });
    }

    /// <summary>For a lost phone: clears two-step sign-in and ends the person's sessions. Team members set it up again at next sign-in.</summary>
    public void ResetTwoFactor(Actor admin, string userId)
    {
        if (!admin.IsAdmin) throw new PortalException(403, "Only administrators can reset two-step sign-in.");
        if (admin.Id == userId) throw PortalException.Conflict("Ask another administrator to reset your own two-step sign-in.");
        _store.Write(d =>
        {
            var u = d.Users.FirstOrDefault(x => x.Id == userId) ?? throw PortalException.NotFound("That account wasn't found.");
            ClearTwoFactor(u);
            u.SecurityStamp = NewStamp();
            _audit.Record(d, admin, "account.2fa_reset", $"Reset two-step sign-in for {u.Email} and ended their sessions.", u.Email);
        });
    }

    private static void ClearTwoFactor(UserAccount u)
    {
        u.TwoFactorEnabled = false;
        u.TotpSecret = null;
        u.PendingTotpSecret = null;
        u.TotpLastStep = 0;
        u.RecoveryCodeHashes.Clear();
    }

    public ClaimsPrincipal Principal(UserAccount u)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, u.Id),
            new(ClaimTypes.Name, u.Name),
            new(ClaimTypes.Email, u.Email),
            new(ClaimTypes.Role, u.Role),
            new(ClaimNames.Stamp, u.SecurityStamp),
            new(ClaimNames.AuthTime, Now.ToUnixTimeSeconds().ToString()),
        };
        if (u.OrganisationId is not null) claims.Add(new Claim(ClaimNames.Organisation, u.OrganisationId));
        return new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));
    }

    /// <summary>
    /// A session stays valid only while the account exists, is turned on, keeps the same role and security stamp,
    /// and the sign-in is less than 12 hours old.
    /// </summary>
    public bool IsSessionValid(ClaimsPrincipal p)
    {
        var id = p.FindFirstValue(ClaimTypes.NameIdentifier);
        var stamp = p.FindFirstValue(ClaimNames.Stamp);
        var role = p.FindFirstValue(ClaimTypes.Role);
        if (!long.TryParse(p.FindFirstValue(ClaimNames.AuthTime), out var at) || Now - DateTimeOffset.FromUnixTimeSeconds(at) > SessionMaxAge) return false;
        return _store.Read(d => d.Users.FirstOrDefault(u => u.Id == id) is { Disabled: false } u && u.SecurityStamp == stamp && u.Role == role
                                && (u.TwoFactorEnabled || !RequiresTwoFactor(u)));
    }

    public JsonObject Me(Actor a) => _store.Read(d =>
    {
        var u = d.Users.FirstOrDefault(x => x.Id == a.Id) ?? throw new PortalException(401, "Please sign in.");
        var org = u.OrganisationId is null ? null : d.Organisations.FirstOrDefault(o => o.Id == u.OrganisationId);
        var request = org is null ? null : d.Requests.FirstOrDefault(r => r.OrganisationId == org.Id);
        return new JsonObject
        {
            ["id"] = u.Id, ["name"] = u.Name, ["email"] = u.Email, ["role"] = u.Role, ["isOwner"] = u.IsOwner,
            ["lastSignInAt"] = u.LastSignInAt,
            ["twoFactorEnabled"] = u.TwoFactorEnabled,
            ["twoFactorRequired"] = Roles.IsTeam(u.Role) && _options.RequireTwoFactorForTeam,
            ["recoveryCodesLeft"] = u.RecoveryCodeHashes.Count,
            ["organisation"] = org is null ? null : new JsonObject { ["id"] = org.Id, ["name"] = org.Name, ["type"] = org.Type, ["registerId"] = org.RegisterId },
            ["requestId"] = request?.Id,
        };
    });

    // ---------------------------------------------------------------- invites and resets

    public JsonObject CreateInvite(Actor creator, InviteInput i)
    {
        var email = Rules.Email(i.Email, "email", "their email");
        var name = (i.Name ?? "").Trim();
        if (name.Length > 120) throw PortalException.Invalid("Keep the name under 120 characters.", "name");
        string role;
        string? orgId;
        if (creator.IsAdmin)
        {
            role = i.Role == Roles.Admin ? Roles.Admin : Roles.Reviewer;
            orgId = null;
        }
        else if (creator.IsInstitution)
        {
            role = Roles.Institution;
            orgId = creator.OrganisationId;
        }
        else throw new PortalException(403, "Only administrators can invite onboarding team members.");

        var raw = NewRawToken();
        var expires = Now + InviteLifetime;
        _store.Write(d =>
        {
            if (creator.IsInstitution && d.Users.FirstOrDefault(u => u.Id == creator.Id) is not { IsOwner: true })
                throw new PortalException(403, "Only the person who registered your organisation can invite colleagues.");
            if (d.Users.Any(u => u.NormalizedEmail == Normalize(email)))
                throw new PortalException(409, "This person already has an account.", "email");
            d.Tokens.RemoveAll(t => t.Purpose == "invite" && t.UsedAt is null && t.Email == Normalize(email));
            d.Tokens.Add(new AccountToken
            {
                Id = OnboardingService.NewId("tok-"), Purpose = "invite", TokenHash = HashToken(raw), Role = role, OrganisationId = orgId,
                Email = Normalize(email), Name = name.Length > 0 ? name : null, CreatedBy = creator.Id, CreatedAt = Now, ExpiresAt = expires,
            });
            _audit.Record(d, creator, "account.invite_created", $"Invited {email} as {RoleLabel(role)}.", email);
        });
        return new JsonObject { ["token"] = raw, ["expiresAt"] = expires };
    }

    /// <summary>What an invite or reset link is for, shown before the person sets a password.</summary>
    public JsonObject DescribeToken(string? raw) => _store.Read(d =>
    {
        var t = FindToken(d, raw, null);
        var org = t.OrganisationId is null ? null : d.Organisations.FirstOrDefault(o => o.Id == t.OrganisationId);
        var user = t.UserId is null ? null : d.Users.FirstOrDefault(u => u.Id == t.UserId);
        return new JsonObject
        {
            ["purpose"] = t.Purpose, ["email"] = user?.Email ?? t.Email, ["name"] = user?.Name ?? t.Name, ["role"] = t.Role,
            ["roleLabel"] = RoleLabel(t.Role), ["organisation"] = org?.Name, ["expiresAt"] = t.ExpiresAt,
        };
    });

    public UserAccount AcceptInvite(AcceptInviteInput i)
    {
        var token = _store.Read(d => FindToken(d, i.Token, "invite"));
        var name = Rules.Text(i.Name, "name", "your name", 2, 120);
        var email = token.Email ?? Rules.Email(i.Email, "email", "your email");
        PasswordPolicy.Check(i.Password, email);
        var hash = _hasher.Hash(i.Password!);
        return _store.Write(d =>
        {
            var t = FindToken(d, i.Token, "invite");
            if (d.Users.Any(u => u.NormalizedEmail == Normalize(email)))
                throw new PortalException(409, "An account with this email already exists. Sign in instead.", "email");
            t.UsedAt = Now;
            var user = new UserAccount
            {
                Id = OnboardingService.NewId("usr-"), Email = email, NormalizedEmail = Normalize(email), Name = name, Role = t.Role,
                OrganisationId = t.OrganisationId, PasswordHash = hash, SecurityStamp = NewStamp(), CreatedAt = Now,
            };
            d.Users.Add(user);
            _audit.Record(d, Actor.From(user), "account.invite_accepted", $"Joined as {RoleLabel(user.Role)}.", email);
            return user;
        });
    }

    public JsonObject CreateResetLink(Actor admin, string userId)
    {
        if (!admin.IsAdmin) throw new PortalException(403, "Only administrators can create reset links.");
        var raw = NewRawToken();
        var expires = Now + ResetLifetime;
        _store.Write(d =>
        {
            var u = d.Users.FirstOrDefault(x => x.Id == userId) ?? throw PortalException.NotFound("That account wasn't found.");
            d.Tokens.RemoveAll(t => t.Purpose == "reset" && t.UsedAt is null && t.UserId == u.Id);
            d.Tokens.Add(new AccountToken
            {
                Id = OnboardingService.NewId("tok-"), Purpose = "reset", TokenHash = HashToken(raw), Role = u.Role, UserId = u.Id,
                OrganisationId = u.OrganisationId, CreatedBy = admin.Id, CreatedAt = Now, ExpiresAt = expires,
            });
            _audit.Record(d, admin, "account.reset_link_created", $"Created a password reset link for {u.Email}.", u.Email);
        });
        return new JsonObject { ["token"] = raw, ["expiresAt"] = expires };
    }

    public void ResetPassword(ResetPasswordInput i)
    {
        var (token, email) = _store.Read(d =>
        {
            var t = FindToken(d, i.Token, "reset");
            return (t, d.Users.First(u => u.Id == t.UserId).Email);
        });
        PasswordPolicy.Check(i.Password, email);
        var hash = _hasher.Hash(i.Password!);
        _store.Write(d =>
        {
            var t = FindToken(d, i.Token, "reset");
            var u = d.Users.First(x => x.Id == t.UserId);
            t.UsedAt = Now;
            u.PasswordHash = hash;
            u.SecurityStamp = NewStamp();
            u.FailedSignIns = 0;
            u.LockedUntil = null;
            _audit.Record(d, Actor.From(u), "account.password_reset", "Set a new password with a reset link. Other sessions were signed out.", u.Email);
        });
    }

    public UserAccount ChangePassword(Actor a, ChangePasswordInput i)
    {
        var user = _store.Read(d => d.Users.FirstOrDefault(u => u.Id == a.Id)) ?? throw new PortalException(401, "Please sign in.");
        if (!_hasher.Verify(i.CurrentPassword ?? "", user.PasswordHash))
            throw PortalException.Invalid("Your current password isn't right.", "currentPassword");
        PasswordPolicy.Check(i.NewPassword, user.Email, "newPassword");
        if (i.NewPassword == i.CurrentPassword) throw PortalException.Invalid("Choose a password different from your current one.", "newPassword");
        var hash = _hasher.Hash(i.NewPassword!);
        return _store.Write(d =>
        {
            var u = d.Users.First(x => x.Id == a.Id);
            u.PasswordHash = hash;
            u.SecurityStamp = NewStamp();
            _audit.Record(d, a, "account.password_changed", "Changed their password. Other sessions were signed out.");
            return u;
        });
    }

    // ---------------------------------------------------------------- people

    public JsonArray People(Actor viewer) => _store.Read(d =>
    {
        IEnumerable<UserAccount> list = viewer.IsAdmin ? d.Users
            : viewer.IsInstitution ? d.Users.Where(u => u.OrganisationId == viewer.OrganisationId)
            : throw new PortalException(403, "Only administrators can see all accounts.");
        var orgs = d.Organisations.ToDictionary(o => o.Id, o => o.Name);
        var invites = d.Tokens.Where(t => t.Purpose == "invite" && t.UsedAt is null && t.ExpiresAt > Now
                                          && (viewer.IsAdmin ? t.OrganisationId is null : t.OrganisationId == viewer.OrganisationId));
        var people = list.OrderBy(u => u.Role == Roles.Institution).ThenBy(u => u.Name).Select(u => (JsonNode)new JsonObject
        {
            ["id"] = u.Id, ["name"] = u.Name, ["email"] = u.Email, ["role"] = u.Role, ["roleLabel"] = RoleLabel(u.Role),
            ["organisation"] = u.OrganisationId is not null && orgs.TryGetValue(u.OrganisationId, out var n) ? n : null,
            ["isOwner"] = u.IsOwner, ["disabled"] = u.Disabled, ["twoFactor"] = u.TwoFactorEnabled, ["lastSignInAt"] = u.LastSignInAt,
            ["lockedUntil"] = u.LockedUntil > Now ? u.LockedUntil : null, ["pending"] = false,
        });
        var pending = invites.Select(t => (JsonNode)new JsonObject
        {
            ["id"] = t.Id, ["name"] = t.Name, ["email"] = t.Email, ["role"] = t.Role, ["roleLabel"] = RoleLabel(t.Role),
            ["pending"] = true, ["expiresAt"] = t.ExpiresAt,
        });
        return new JsonArray(people.Concat(pending).ToArray());
    });

    public void SetDisabled(Actor admin, string userId, bool disabled)
    {
        if (!admin.IsAdmin) throw new PortalException(403, "Only administrators can turn accounts on or off.");
        if (admin.Id == userId) throw PortalException.Conflict("You can't turn off your own account.");
        _store.Write(d =>
        {
            var u = d.Users.FirstOrDefault(x => x.Id == userId) ?? throw PortalException.NotFound("That account wasn't found.");
            u.Disabled = disabled;
            u.SecurityStamp = NewStamp();
            _audit.Record(d, admin, disabled ? "account.disabled" : "account.enabled",
                disabled ? $"Turned off {u.Email} and ended their sessions." : $"Turned on {u.Email}.", u.Email);
        });
    }

    public void SignOutEverywhere(Actor actor, string userId)
    {
        if (!actor.IsAdmin && actor.Id != userId) throw new PortalException(403, "You can only sign yourself out everywhere.");
        _store.Write(d =>
        {
            var u = d.Users.FirstOrDefault(x => x.Id == userId) ?? throw PortalException.NotFound("That account wasn't found.");
            u.SecurityStamp = NewStamp();
            _audit.Record(d, actor, "account.sessions_revoked", $"Ended every session for {u.Email}.", u.Email);
        });
    }

    public void RevokeInvite(Actor actor, string tokenId) => _store.Write(d =>
    {
        var t = d.Tokens.FirstOrDefault(x => x.Id == tokenId && x.Purpose == "invite" && x.UsedAt is null)
                ?? throw PortalException.NotFound("That invite wasn't found.");
        var allowed = actor.IsAdmin ? t.OrganisationId is null : actor.IsInstitution && t.OrganisationId == actor.OrganisationId;
        if (!allowed) throw new PortalException(403, "You can't cancel this invite.");
        d.Tokens.Remove(t);
        _audit.Record(d, actor, "account.invite_revoked", $"Cancelled the invite for {t.Email}.", t.Email);
    });

    /// <summary>If there's no administrator yet, creates a one-time link for setting one up and returns its token.</summary>
    public string? EnsureFirstAdmin()
    {
        if (_store.Read(d => d.Users.Any(u => u.Role == Roles.Admin && !u.Disabled))) return null;
        var raw = NewRawToken();
        _store.Write(d =>
        {
            d.Tokens.RemoveAll(t => t.Purpose == "invite" && t.Role == Roles.Admin && t.CreatedBy == "setup" && t.UsedAt is null);
            d.Tokens.Add(new AccountToken
            {
                Id = OnboardingService.NewId("tok-"), Purpose = "invite", TokenHash = HashToken(raw), Role = Roles.Admin,
                CreatedBy = "setup", CreatedAt = Now, ExpiresAt = Now + TimeSpan.FromHours(24),
            });
            _audit.Record(d, Actor.System, "account.setup_link_created", "No administrator exists, so a one-time setup link was created.");
        });
        return raw;
    }

    /// <summary>
    /// Creates the administrator named in the deployment settings (<c>Bootstrap:*</c>) when no account has that email.
    /// Meant for hosts whose storage resets on restart: the same sign-in, and with an authenticator key the same codes,
    /// keep working. Settings that fail the password or key rules are refused, never weakened.
    /// </summary>
    public bool EnsureConfiguredAdmin(string email, string? name, string password, string? totpKey)
    {
        string address;
        try { address = Rules.Email(email, "email", "the administrator email"); }
        catch (PortalException) { throw new InvalidOperationException("Bootstrap:AdminEmail isn't a valid email address."); }
        if (PasswordPolicy.Problem(password, address) is { } problem) throw new InvalidOperationException($"Bootstrap:AdminPassword is refused: {problem}");
        byte[]? secret = null;
        if (!string.IsNullOrWhiteSpace(totpKey))
        {
            try { secret = Totp.Base32Decode(totpKey); }
            catch (FormatException) { throw new InvalidOperationException("Bootstrap:AdminTotpSecret must be a base32 authenticator key."); }
            if (secret.Length < 20) throw new InvalidOperationException("Bootstrap:AdminTotpSecret must be at least 32 base32 characters (160 bits).");
        }
        if (_store.Read(d => d.Users.Any(u => u.NormalizedEmail == Normalize(address)))) return false;
        var hash = _hasher.Hash(password);
        return _store.Write(d =>
        {
            if (d.Users.Any(u => u.NormalizedEmail == Normalize(address))) return false;
            var displayName = string.IsNullOrWhiteSpace(name) ? "Administrator" : name.Trim();
            var u = CreateUserDirect(d, address, displayName, Roles.Admin, null, hash, owner: false, secret);
            _audit.Record(d, Actor.System, "account.admin_from_settings", $"Administrator {u.Email} created from the deployment settings.", u.Id);
            return true;
        });
    }

    /// <summary>Creates an account directly in the store (used by tests). Pass a TOTP secret to create it with two-step sign-in on.</summary>
    internal UserAccount CreateUserDirect(StoreData d, string email, string name, string role, string? orgId, string passwordHash, bool owner, byte[]? totpSecret = null)
    {
        var u = new UserAccount
        {
            Id = OnboardingService.NewId("usr-"), Email = email, NormalizedEmail = Normalize(email), Name = name, Role = role,
            OrganisationId = orgId, IsOwner = owner, PasswordHash = passwordHash, SecurityStamp = NewStamp(), CreatedAt = Now,
        };
        if (totpSecret is not null)
        {
            u.TwoFactorEnabled = true;
            u.TotpSecret = _totpSecrets.Protect(Totp.Base32Encode(totpSecret));
        }
        d.Users.Add(u);
        return u;
    }

    public static string RoleLabel(string role) => role switch
    {
        Roles.Admin => "administrator",
        Roles.Reviewer => "onboarding reviewer",
        _ => "institution user",
    };

    private AccountToken FindToken(StoreData d, string? raw, string? purpose)
    {
        var invalid = PortalException.NotFound("This link isn't valid any more. It may have been used already or expired. Ask for a new one.");
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 100) throw invalid;
        var hash = HashToken(raw.Trim());
        var t = d.Tokens.FirstOrDefault(x => CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(x.TokenHash), Encoding.ASCII.GetBytes(hash)));
        if (t is null || t.UsedAt is not null || t.ExpiresAt < Now || (purpose is not null && t.Purpose != purpose)) throw invalid;
        return t;
    }

    private static string NewRawToken() => Base64Url.Encode(RandomNumberGenerator.GetBytes(32));
    private static string HashToken(string raw) => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes(raw)));
    private static string NewStamp() => Base64Url.Encode(RandomNumberGenerator.GetBytes(16));
}
