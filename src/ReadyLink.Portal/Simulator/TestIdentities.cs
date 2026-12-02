using System.Text;
using System.Text.Json.Nodes;

namespace ReadyLink.Portal.Simulator;

/// <summary>Made-up people for the test sign-in service. None of them is a real record.</summary>
public sealed record TestIdentity(
    string Id, string DisplayId, string Name, string Birthdate, string Gender, string Phone, string Email,
    string Region, string City, string SubCity, bool FailsSignIn = false)
{
    public string Initials => string.Concat(Name.Split(' ', StringSplitOptions.RemoveEmptyEntries).Take(2).Select(p => p[0]));

    public JsonNode? Claim(string key) => key switch
    {
        "name" => Name,
        "birthdate" => Birthdate,
        "gender" => Gender,
        "phone_number" => Phone,
        "email" => Email,
        "address" => new JsonObject
        {
            ["formatted"] = $"{SubCity}, {City}, {Region}",
            ["region"] = Region,
            ["locality"] = City,
            ["street_address"] = SubCity,
            ["country"] = "ET",
        },
        "picture" => Picture(),
        _ => null,
    };

    /// <summary>A small generated portrait placeholder (initials on a circle), as a data URI.</summary>
    private string Picture()
    {
        var svg = $"<svg xmlns='http://www.w3.org/2000/svg' width='96' height='96'><rect width='96' height='96' rx='48' fill='#cfe3dc'/>" +
                  $"<text x='48' y='58' font-family='sans-serif' font-size='34' text-anchor='middle' fill='#1d4d40'>{Initials}</text></svg>";
        return "data:image/svg+xml;base64," + Convert.ToBase64String(Encoding.UTF8.GetBytes(svg));
    }
}

public static class TestIdentities
{
    public const string TestOtp = "111111";

    public static readonly TestIdentity[] All =
    {
        new("t1", "TEST-0001", "Hana Tesfaye", "1992-04-17", "Female", "+251000000101", "hana.test@example.org", "Addis Ababa", "Addis Ababa", "Bole"),
        new("t2", "TEST-0002", "Dawit Alemu", "1985-11-02", "Male", "+251000000102", "dawit.test@example.org", "Oromia", "Adama", "Bole Kebele 04"),
        new("t3", "TEST-0003", "Meron Bekele", "2001-01-23", "Female", "+251000000103", "meron.test@example.org", "Amhara", "Bahir Dar", "Belay Zeleke"),
        new("t4", "TEST-0004", "Yonas Girma", "1978-07-30", "Male", "+251000000104", "yonas.test@example.org", "Sidama", "Hawassa", "Tabor"),
        new("t5", "TEST-0005", "Locked record", "1990-01-01", "Female", "+251000000105", "locked.test@example.org", "Addis Ababa", "Addis Ababa", "Arada", FailsSignIn: true),
    };

    public static TestIdentity? Find(string? id) => All.FirstOrDefault(i => i.Id == id);
}
