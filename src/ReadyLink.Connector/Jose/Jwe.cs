using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ReadyLink.Connector.Jose;

/// <summary>
/// Compact JSON Web Encryption (RFC 7516) with RSA-OAEP key wrapping and AES-GCM content encryption.
/// Decrypts RSA-OAEP-256 or RSA-OAEP with A128GCM, A192GCM or A256GCM, which covers what eSignet deployments advertise.
/// </summary>
public static class Jwe
{
    public const string Alg = "RSA-OAEP-256";
    public const string Enc = "A256GCM";

    public static readonly string[] SupportedAlgs = { "RSA-OAEP-256", "RSA-OAEP" };
    public static readonly string[] SupportedEncs = { "A128GCM", "A192GCM", "A256GCM" };

    public static bool LooksLikeJwe(string compact) => compact.Trim().Split('.').Length == 5;

    public static string Encrypt(string plaintext, RSA recipientPublicKey, string? kid, string? cty = "JWT", string alg = Alg, string enc = Enc)
    {
        var padding = Padding(alg);
        var keyBytes = KeyLength(enc);
        var header = new JsonObject { ["alg"] = alg, ["enc"] = enc };
        if (kid is not null) header["kid"] = kid;
        if (cty is not null) header["cty"] = cty;
        var headerB64 = Base64Url.Encode(header.ToJsonString());

        var cek = RandomNumberGenerator.GetBytes(keyBytes);
        var iv = RandomNumberGenerator.GetBytes(12);
        var data = Encoding.UTF8.GetBytes(plaintext);
        var cipher = new byte[data.Length];
        var tag = new byte[16];
        using (var gcm = new AesGcm(cek, tag.Length))
            gcm.Encrypt(iv, data, cipher, tag, Encoding.ASCII.GetBytes(headerB64));
        var wrappedKey = recipientPublicKey.Encrypt(cek, padding);
        CryptographicOperations.ZeroMemory(cek);

        return string.Join('.', headerB64, Base64Url.Encode(wrappedKey), Base64Url.Encode(iv),
            Base64Url.Encode(cipher), Base64Url.Encode(tag));
    }

    public static string Decrypt(string compact, RSA privateKey)
    {
        var parts = compact.Trim().Split('.');
        if (parts.Length != 5) throw new FormatException($"An encrypted token has 5 parts; this one has {parts.Length}.");
        var header = JsonNode.Parse(Base64Url.DecodeToString(parts[0])) as JsonObject
            ?? throw new FormatException("The encrypted token's header is not JSON.");
        var alg = header["alg"]?.GetValue<string>() ?? "";
        var enc = header["enc"]?.GetValue<string>() ?? "";
        var padding = Padding(alg);
        var keyBytes = KeyLength(enc);

        var cek = privateKey.Decrypt(Base64Url.Decode(parts[1]), padding);
        try
        {
            if (cek.Length != keyBytes) throw new CryptographicException($"The content key is {cek.Length * 8} bits, but {enc} needs {keyBytes * 8}.");
            var iv = Base64Url.Decode(parts[2]);
            var cipher = Base64Url.Decode(parts[3]);
            var tag = Base64Url.Decode(parts[4]);
            var plain = new byte[cipher.Length];
            using var gcm = new AesGcm(cek, tag.Length);
            gcm.Decrypt(iv, cipher, tag, plain, Encoding.ASCII.GetBytes(parts[0]));
            return Encoding.UTF8.GetString(plain);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(cek);
        }
    }

    private static RSAEncryptionPadding Padding(string alg) => alg switch
    {
        "RSA-OAEP-256" => RSAEncryptionPadding.OaepSHA256,
        "RSA-OAEP" => RSAEncryptionPadding.OaepSHA1,
        _ => throw new NotSupportedException($"Key wrapping \"{alg}\" isn't supported. Use RSA-OAEP-256 or RSA-OAEP."),
    };

    private static int KeyLength(string enc) => enc switch
    {
        "A128GCM" => 16,
        "A192GCM" => 24,
        "A256GCM" => 32,
        _ => throw new NotSupportedException($"Content encryption \"{enc}\" isn't supported. Use A128GCM, A192GCM or A256GCM."),
    };
}
