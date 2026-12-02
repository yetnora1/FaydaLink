using System.Security.Cryptography;
using System.Text;
using ReadyLink.Portal.Services;

namespace ReadyLink.Portal.Security;

/// <summary>
/// PBKDF2-HMAC-SHA256 password hashes with a random 16-byte salt, stored as
/// <c>pbkdf2-sha256$iterations$salt$hash</c>. 600,000 iterations follows OWASP's current guidance.
/// </summary>
public sealed class PasswordHasher
{
    public const int DefaultIterations = 600_000;
    private const string Scheme = "pbkdf2-sha256";

    public PasswordHasher(int iterations = DefaultIterations)
    {
        if (iterations < 1_000) throw new ArgumentOutOfRangeException(nameof(iterations));
        Iterations = iterations;
        // Used when no account matches, so a failed sign-in takes as long whether or not the email exists.
        DummyHash = Hash(Convert.ToBase64String(RandomNumberGenerator.GetBytes(18)));
    }

    public int Iterations { get; }
    public string DummyHash { get; }

    public string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, Iterations, HashAlgorithmName.SHA256, 32);
        return $"{Scheme}${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public bool Verify(string password, string stored)
    {
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != Scheme || !int.TryParse(parts[1], out var iterations) || iterations < 1_000) return false;
        byte[] salt, expected;
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException)
        {
            return false;
        }
        var actual = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    /// <summary>True when the hash was made with fewer iterations than today's setting, so it should be upgraded at sign-in.</summary>
    public bool NeedsUpgrade(string stored) =>
        stored.Split('$') is { Length: 4 } p && int.TryParse(p[1], out var i) && i < Iterations;
}

/// <summary>Password rules in the spirit of NIST SP 800-63B: length over complexity, and no common or personal passwords.</summary>
public static class PasswordPolicy
{
    public const int MinLength = 12;
    public const int MaxLength = 128;

    private static readonly HashSet<string> Common = new(StringComparer.OrdinalIgnoreCase)
    {
        "password1234", "password12345", "password123!", "password@123", "passw0rd1234", "123456789012", "1234567890123",
        "qwertyuiop12", "qwerty123456", "qwertyuiopas", "abc123456789", "123456789abc", "iloveyou1234", "admin1234567",
        "administrator", "welcome12345", "welcome@1234", "letmein12345", "changeme1234", "000000000000", "111111111111",
        "ethiopia1234", "ethiopia@123", "addisababa12", "addisababa123", "fayda1234567", "readylink123", "bank12345678",
    };

    /// <summary>Returns a friendly reason the password can't be used, or null if it's fine.</summary>
    public static string? Problem(string? password, string? email)
    {
        if (string.IsNullOrEmpty(password)) return "Please choose a password.";
        if (password.Length < MinLength) return $"Use at least {MinLength} characters. A short sentence is easy to remember and hard to guess.";
        if (password.Length > MaxLength) return $"Use at most {MaxLength} characters.";
        if (password.Distinct().Count() < 4) return "This password is too easy to guess. Use a mix of words or characters.";
        if (Common.Contains(password)) return "This password is too common. Choose something less predictable.";
        var local = (email ?? "").Split('@')[0];
        if (local.Length >= 4 && password.Contains(local, StringComparison.OrdinalIgnoreCase))
            return "Don't use your email address in your password.";
        return null;
    }

    public static void Check(string? password, string? email, string field = "password")
    {
        if (Problem(password, email) is { } problem) throw PortalException.Invalid(problem, field);
    }
}
