using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ReadyLink.Connector.Jose;

/// <summary>A decoded compact JWS. Nothing in it is trusted until <see cref="Jws.Verify"/> succeeds.</summary>
public sealed class JwsToken
{
    internal JwsToken(string signingInput, byte[] signature, JsonObject header, JsonObject payload)
    {
        SigningInput = signingInput;
        Signature = signature;
        Header = header;
        Payload = payload;
    }

    public string SigningInput { get; }
    public byte[] Signature { get; }
    public JsonObject Header { get; }
    public JsonObject Payload { get; }
    public string? Alg => Header["alg"]?.GetValue<string>();
    public string? Kid => Header["kid"]?.GetValue<string>();

    public string? GetString(string claim) =>
        Payload[claim] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    public long? GetLong(string claim) =>
        Payload[claim] is JsonValue v && v.TryGetValue<long>(out var l) ? l : null;
}

/// <summary>Compact JSON Web Signatures (RFC 7515). Signs with RS256; verifies RS256 and PS256 only.</summary>
public static class Jws
{
    public static string Sign(JsonObject payload, RSA key, string? kid, string typ = "JWT") =>
        Sign(payload.ToJsonString(), key, kid, typ);

    public static string Sign(string payloadJson, RSA key, string? kid, string typ = "JWT")
    {
        var header = new JsonObject { ["alg"] = "RS256", ["typ"] = typ };
        if (kid is not null) header["kid"] = kid;
        var signingInput = Base64Url.Encode(header.ToJsonString()) + "." + Base64Url.Encode(payloadJson);
        var sig = key.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return signingInput + "." + Base64Url.Encode(sig);
    }

    /// <summary>Splits and parses a compact JWS without checking the signature.</summary>
    public static JwsToken Decode(string compact)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(compact);
        var parts = compact.Trim().Split('.');
        if (parts.Length != 3) throw new FormatException($"A signed token has 3 parts separated by dots; this one has {parts.Length}.");
        JsonObject header, payload;
        try
        {
            header = JsonNode.Parse(Base64Url.DecodeToString(parts[0])) as JsonObject ?? throw new FormatException();
            payload = JsonNode.Parse(Base64Url.DecodeToString(parts[1])) as JsonObject ?? throw new FormatException();
        }
        catch (Exception ex) when (ex is JsonException or FormatException)
        {
            throw new FormatException("The token's header or body is not valid base64url JSON.", ex);
        }
        return new JwsToken(parts[0] + "." + parts[1], Base64Url.Decode(parts[2]), header, payload);
    }

    /// <summary>
    /// Checks an RS256 or PS256 signature (Fayda's sandbox has been seen signing ID tokens with PS256 while its
    /// discovery document lists RS256). Any other "alg", including "none", is rejected.
    /// </summary>
    public static bool Verify(JwsToken token, RSA key)
    {
        var padding = token.Alg switch
        {
            "RS256" => RSASignaturePadding.Pkcs1,
            "PS256" => RSASignaturePadding.Pss,
            _ => null,
        };
        if (padding is null) return false;
        try
        {
            return key.VerifyData(Encoding.ASCII.GetBytes(token.SigningInput), token.Signature, HashAlgorithmName.SHA256, padding);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
