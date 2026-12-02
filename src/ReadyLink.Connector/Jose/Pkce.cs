using System.Security.Cryptography;
using System.Text;

namespace ReadyLink.Connector.Jose;

/// <summary>Proof Key for Code Exchange with the S256 method (RFC 7636).</summary>
public static class Pkce
{
    /// <summary>A 43-character high-entropy code verifier.</summary>
    public static string CreateVerifier() => Base64Url.Encode(RandomNumberGenerator.GetBytes(32));

    public static string Challenge(string verifier) =>
        Base64Url.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));

    /// <summary>Verifiers must be 43-128 characters from the unreserved set.</summary>
    public static bool IsValidVerifier(string? verifier) =>
        verifier is { Length: >= 43 and <= 128 } &&
        verifier.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '.' or '_' or '~');

    public static bool Matches(string verifier, string challenge) =>
        CryptographicOperations.FixedTimeEquals(
            Encoding.ASCII.GetBytes(Challenge(verifier)), Encoding.ASCII.GetBytes(challenge));
}
