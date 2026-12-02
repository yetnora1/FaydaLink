using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;

namespace ReadyLink.Connector.Jose;

/// <summary>An RSA JSON Web Key (RFC 7517 / RFC 7518 section 6.3), public or private.</summary>
public sealed class RsaJwk
{
    [JsonPropertyName("kty")] public string Kty { get; set; } = "RSA";
    [JsonPropertyName("kid"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Kid { get; set; }
    [JsonPropertyName("use"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Use { get; set; }
    [JsonPropertyName("alg"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Alg { get; set; }
    [JsonPropertyName("n")] public string N { get; set; } = "";
    [JsonPropertyName("e")] public string E { get; set; } = "";
    [JsonPropertyName("d"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? D { get; set; }
    [JsonPropertyName("p"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? P { get; set; }
    [JsonPropertyName("q"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Q { get; set; }
    [JsonPropertyName("dp"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? DP { get; set; }
    [JsonPropertyName("dq"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? DQ { get; set; }
    [JsonPropertyName("qi"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? QI { get; set; }

    [JsonIgnore] public bool HasPrivateKey => !string.IsNullOrEmpty(D);

    /// <summary>Key size in bits, from the modulus.</summary>
    [JsonIgnore] public int KeySizeBits => TrimLeadingZeros(Base64Url.Decode(N)).Length * 8;

    private static readonly JsonSerializerOptions Compact = new() { WriteIndented = false };
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };

    public static RsaJwk FromRsa(RSA rsa, bool includePrivate, string? use = "sig", string? alg = "RS256")
    {
        var p = rsa.ExportParameters(includePrivate);
        var jwk = new RsaJwk
        {
            N = Base64Url.Encode(TrimLeadingZeros(p.Modulus!)),
            E = Base64Url.Encode(TrimLeadingZeros(p.Exponent!)),
            Use = use,
            Alg = alg,
        };
        if (includePrivate)
        {
            jwk.D = Base64Url.Encode(p.D!);
            jwk.P = Base64Url.Encode(p.P!);
            jwk.Q = Base64Url.Encode(p.Q!);
            jwk.DP = Base64Url.Encode(p.DP!);
            jwk.DQ = Base64Url.Encode(p.DQ!);
            jwk.QI = Base64Url.Encode(p.InverseQ!);
        }
        jwk.Kid = jwk.ComputeThumbprint();
        return jwk;
    }

    /// <summary>Creates a new RSA key pair as a private JWK.</summary>
    public static RsaJwk Generate(int bits = 2048, string use = "sig", string alg = "RS256")
    {
        using var rsa = RSA.Create(bits);
        return FromRsa(rsa, includePrivate: true, use, alg);
    }

    /// <summary>
    /// Reads a key from text: a JWK, a JWK Set ({"keys":[...]}), a base64-encoded JWK,
    /// a PEM key (PKCS#8, PKCS#1 or SPKI) or a PEM certificate (public key only).
    /// </summary>
    public static RsaJwk Parse(string text)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(text);
        var t = text.Trim();
        if (t.StartsWith("-----BEGIN", StringComparison.Ordinal)) return FromPem(t);
        if (!t.StartsWith('{'))
        {
            // Fayda/eSignet guides often hand keys over as a base64-encoded JWK.
            try { t = Encoding.UTF8.GetString(Convert.FromBase64String(t)).Trim(); }
            catch (FormatException) { throw new FormatException("This doesn't look like a JWK, a base64-encoded JWK or a PEM key."); }
        }

        var node = JsonNode.Parse(t) as JsonObject ?? throw new FormatException("The key must be a JSON object.");
        if (node["keys"] is JsonArray keys)
        {
            var objs = keys.OfType<JsonObject>().ToList();
            node = objs.FirstOrDefault(k => k["d"] is not null) ?? objs.FirstOrDefault()
                ?? throw new FormatException("The key set is empty.");
        }
        var jwk = node.Deserialize<RsaJwk>() ?? throw new FormatException("The key could not be read.");
        if (!string.Equals(jwk.Kty, "RSA", StringComparison.Ordinal))
            throw new FormatException($"Only RSA keys are supported (this key is \"{jwk.Kty}\").");
        if (string.IsNullOrEmpty(jwk.N) || string.IsNullOrEmpty(jwk.E))
            throw new FormatException("The key is missing its modulus (n) or exponent (e).");
        jwk.Kid ??= jwk.ComputeThumbprint();
        return jwk;
    }

    public static RsaJwk FromPem(string pem)
    {
        if (pem.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal))
        {
            using var cert = X509Certificate2.CreateFromPem(pem);
            using var pub = cert.GetRSAPublicKey() ?? throw new FormatException("The certificate does not hold an RSA key.");
            return FromRsa(pub, includePrivate: false);
        }
        using var rsa = RSA.Create();
        rsa.ImportFromPem(pem);
        var isPrivate = pem.Contains("PRIVATE KEY", StringComparison.Ordinal);
        return FromRsa(rsa, includePrivate: isPrivate);
    }

    public RSA ToRsa()
    {
        var rsa = RSA.Create();
        rsa.ImportParameters(ToParameters());
        return rsa;
    }

    public RSAParameters ToParameters()
    {
        var modulus = TrimLeadingZeros(Base64Url.Decode(N));
        var p = new RSAParameters { Modulus = modulus, Exponent = TrimLeadingZeros(Base64Url.Decode(E)) };
        if (HasPrivateKey)
        {
            if (P is null || Q is null || DP is null || DQ is null || QI is null)
                throw new FormatException("The private key is missing its CRT values (p, q, dp, dq, qi).");
            var half = (modulus.Length + 1) / 2;
            p.D = PadLeft(Base64Url.Decode(D!), modulus.Length);
            p.P = PadLeft(Base64Url.Decode(P), half);
            p.Q = PadLeft(Base64Url.Decode(Q), half);
            p.DP = PadLeft(Base64Url.Decode(DP), half);
            p.DQ = PadLeft(Base64Url.Decode(DQ), half);
            p.InverseQ = PadLeft(Base64Url.Decode(QI), half);
        }
        return p;
    }

    /// <summary>The public half of this key, keeping kid/use/alg.</summary>
    public RsaJwk PublicOnly() => new() { Kty = Kty, Kid = Kid, Use = Use, Alg = Alg, N = N, E = E };

    /// <summary>RFC 7638 JWK thumbprint (SHA-256, base64url).</summary>
    public string ComputeThumbprint()
    {
        var canonical = $"{{\"e\":\"{E}\",\"kty\":\"RSA\",\"n\":\"{N}\"}}";
        return Base64Url.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    /// <summary>True when both keys share the same public modulus and exponent.</summary>
    public bool SamePublicKey(RsaJwk other) =>
        TrimLeadingZeros(Base64Url.Decode(N)).AsSpan().SequenceEqual(TrimLeadingZeros(Base64Url.Decode(other.N))) &&
        TrimLeadingZeros(Base64Url.Decode(E)).AsSpan().SequenceEqual(TrimLeadingZeros(Base64Url.Decode(other.E)));

    public string ToJson(bool indented = false) => JsonSerializer.Serialize(this, indented ? Indented : Compact);

    /// <summary>The private key as PKCS#8 PEM, for stacks that prefer PEM files.</summary>
    public string ToPrivatePem()
    {
        if (!HasPrivateKey) throw new InvalidOperationException("This key has no private part.");
        using var rsa = ToRsa();
        return rsa.ExportPkcs8PrivateKeyPem();
    }

    public string ToPublicPem()
    {
        using var rsa = ToRsa();
        return rsa.ExportSubjectPublicKeyInfoPem();
    }

    internal static byte[] TrimLeadingZeros(byte[] value)
    {
        var i = 0;
        while (i < value.Length - 1 && value[i] == 0) i++;
        return i == 0 ? value : value[i..];
    }

    private static byte[] PadLeft(byte[] value, int length)
    {
        value = TrimLeadingZeros(value);
        if (value.Length >= length) return value;
        var padded = new byte[length];
        Buffer.BlockCopy(value, 0, padded, length - value.Length, value.Length);
        return padded;
    }
}
