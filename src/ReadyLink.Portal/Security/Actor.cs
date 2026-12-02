using System.Security.Claims;
using ReadyLink.Portal.Domain;
using ReadyLink.Portal.Services;

namespace ReadyLink.Portal.Security;

/// <summary>The signed-in person behind an action.</summary>
public sealed record Actor(string Id, string Name, string Email, string Role, string? OrganisationId)
{
    public bool IsTeam => Roles.IsTeam(Role);
    public bool IsAdmin => Role == Roles.Admin;
    public bool IsInstitution => Role == Roles.Institution;

    /// <summary>How the person appears in timelines.</summary>
    public string Display => IsTeam ? $"{Name}, onboarding team" : Name;

    public static readonly Actor System = new("system", "ReadyLink", "", "system", null);

    public static Actor From(UserAccount u) => new(u.Id, u.Name, u.Email, u.Role, u.OrganisationId);
}

public static class ClaimNames
{
    public const string Organisation = "org";
    public const string Stamp = "stamp";
    public const string AuthTime = "auth_time";
}

public static class ActorExtensions
{
    public static Actor? Actor(this ClaimsPrincipal user)
    {
        if (user.Identity?.IsAuthenticated != true) return null;
        var id = user.FindFirstValue(ClaimTypes.NameIdentifier);
        var role = user.FindFirstValue(ClaimTypes.Role);
        if (id is null || role is null) return null;
        return new Actor(id, user.FindFirstValue(ClaimTypes.Name) ?? "", user.FindFirstValue(ClaimTypes.Email) ?? "", role,
            user.FindFirstValue(ClaimNames.Organisation));
    }

    /// <summary>The signed-in person, or a 401 if there is none.</summary>
    public static Actor RequireActor(this HttpContext ctx) =>
        ctx.User.Actor() ?? throw new PortalException(401, "Please sign in.");
}
