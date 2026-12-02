using System.Text;

namespace ReadyLink.Connector.Jose;

/// <summary>Base64url encoding without padding (RFC 7515, section 2).</summary>
public static class Base64Url
{
    public static string Encode(byte[] data) =>
        Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string Encode(string text) => Encode(Encoding.UTF8.GetBytes(text));

    public static byte[] Decode(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var s = value.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 0: break;
            case 2: s += "=="; break;
            case 3: s += "="; break;
            default: throw new FormatException("The value is not valid base64url.");
        }
        return Convert.FromBase64String(s);
    }

    public static string DecodeToString(string value) => Encoding.UTF8.GetString(Decode(value));
}
