using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Nodes;
using ReadyLink.Connector.Jose;

namespace ReadyLink.Tests;

public class JoseTests
{
    [Fact]
    public void Pkce_matches_the_rfc7636_example()
    {
        const string verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        Assert.Equal("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", Pkce.Challenge(verifier));
        Assert.True(Pkce.Matches(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
        Assert.True(Pkce.IsValidVerifier(verifier));
        Assert.False(Pkce.IsValidVerifier("short"));
        Assert.Equal(43, Pkce.CreateVerifier().Length);
    }

    [Fact]
    public void Jws_round_trips_and_detects_tampering()
    {
        var key = RsaJwk.Generate();
        using var priv = key.ToRsa();
        var token = Jws.Sign(new JsonObject { ["sub"] = "abc", ["n"] = 1 }, priv, key.Kid);

        using var pub = key.PublicOnly().ToRsa();
        var decoded = Jws.Decode(token);
        Assert.True(Jws.Verify(decoded, pub));
        Assert.Equal("abc", decoded.GetString("sub"));
        Assert.Equal(key.Kid, decoded.Kid);

        var parts = token.Split('.');
        var forged = parts[0] + "." + Base64Url.Encode("{\"sub\":\"evil\"}") + "." + parts[2];
        Assert.False(Jws.Verify(Jws.Decode(forged), pub));
    }

    [Fact]
    public void Jws_rejects_alg_none()
    {
        var key = RsaJwk.Generate();
        using var pub = key.ToRsa();
        var unsigned = Base64Url.Encode("{\"alg\":\"none\"}") + "." + Base64Url.Encode("{\"sub\":\"x\"}") + ".";
        Assert.False(Jws.Verify(Jws.Decode(unsigned), pub));
    }

    [Fact]
    public void Jwe_round_trips_with_rsa_oaep_256_and_a256gcm()
    {
        var key = RsaJwk.Generate(use: "enc", alg: Jwe.Alg);
        using var pub = key.PublicOnly().ToRsa();
        var compact = Jwe.Encrypt("hello, ሰላም", pub, key.Kid);
        Assert.True(Jwe.LooksLikeJwe(compact));
        using var priv = key.ToRsa();
        Assert.Equal("hello, ሰላም", Jwe.Decrypt(compact, priv));

        var parts = compact.Split('.');
        var tag = Base64Url.Decode(parts[4]);
        tag[0] ^= 0xFF;
        parts[4] = Base64Url.Encode(tag);
        Assert.ThrowsAny<CryptographicException>(() => Jwe.Decrypt(string.Join('.', parts), priv));
    }

    [Fact]
    public void Jwk_parses_jwk_jwk_set_base64_and_pem_forms()
    {
        var key = RsaJwk.Generate();
        var fromJson = RsaJwk.Parse(key.ToJson());
        Assert.True(fromJson.HasPrivateKey);
        Assert.True(fromJson.SamePublicKey(key));

        var set = "{\"keys\":[" + key.PublicOnly().ToJson() + "]}";
        Assert.False(RsaJwk.Parse(set).HasPrivateKey);

        var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(key.ToJson()));
        Assert.True(RsaJwk.Parse(b64).SamePublicKey(key));

        var pem = key.ToPrivatePem();
        var fromPem = RsaJwk.Parse(pem);
        Assert.True(fromPem.HasPrivateKey);
        Assert.True(fromPem.SamePublicKey(key));
        Assert.False(RsaJwk.Parse(key.ToPublicPem()).HasPrivateKey);

        // A key parsed from PEM must still sign and verify (CRT values padded correctly).
        using var rsa = fromPem.ToRsa();
        var sig = rsa.SignData(new byte[] { 1, 2, 3 }, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var pub = key.PublicOnly().ToRsa();
        Assert.True(pub.VerifyData(new byte[] { 1, 2, 3 }, sig, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public void Jwk_reads_the_key_inside_a_certificate()
    {
        using var rsa = RSA.Create(2048);
        var cert = new CertificateRequest("CN=Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var pem = cert.ExportCertificatePem();
        var jwk = RsaJwk.Parse(pem);
        Assert.True(jwk.SamePublicKey(RsaJwk.FromRsa(rsa, includePrivate: false)));
        Assert.Equal(2048, jwk.KeySizeBits);
    }

    [Fact]
    public void Thumbprint_matches_the_rfc7638_example()
    {
        var jwk = new RsaJwk
        {
            N = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
            E = "AQAB",
        };
        Assert.Equal("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs", jwk.ComputeThumbprint());
    }

    [Theory]
    [InlineData("RSA-OAEP-256", "A256GCM")]
    [InlineData("RSA-OAEP-256", "A192GCM")]
    [InlineData("RSA-OAEP", "A128GCM")]
    public void Jwe_round_trips_with_every_supported_algorithm(string alg, string enc)
    {
        using var rsa = RSA.Create(2048);
        var token = Jwe.Encrypt("{\"name\":\"Abebe Kebede\"}", rsa, "enc-1", "JWT", alg, enc);
        var header = JsonNode.Parse(Base64Url.DecodeToString(token.Split('.')[0]))!;
        Assert.Equal(alg, header["alg"]!.GetValue<string>());
        Assert.Equal(enc, header["enc"]!.GetValue<string>());
        Assert.Equal("{\"name\":\"Abebe Kebede\"}", Jwe.Decrypt(token, rsa));

        var parts = token.Split('.');
        parts[3] = Base64Url.Encode(new byte[Base64Url.Decode(parts[3]).Length]); // tampered ciphertext
        Assert.ThrowsAny<CryptographicException>(() => Jwe.Decrypt(string.Join('.', parts), rsa));
    }

    [Fact]
    public void GetClaim_falls_back_to_a_language_tagged_detail()
    {
        var result = new ReadyLink.Connector.SignInResult
        {
            Subject = "s", AccessToken = "a", IdTokenClaims = new JsonObject(),
            Claims = new JsonObject { ["name#en"] = "Abebe Kebede", ["name#am"] = "አበበ ከበደ", ["gender"] = "Male" },
        };
        Assert.Equal("Abebe Kebede", result.GetClaim("name", "en"));
        Assert.Equal("አበበ ከበደ", result.GetClaim("name", "am"));
        Assert.Equal("Male", result.GetClaim("gender", "en"));
        Assert.NotNull(result.GetClaim("name"));
        Assert.Null(result.GetClaim("email"));
    }

    [Theory]
    [InlineData("RS256")]
    [InlineData("PS256")] // Fayda's sandbox has signed ID tokens with PS256 while listing RS256
    public void Rs256_and_ps256_signatures_verify_and_tampering_or_other_keys_fail(string alg)
    {
        using var rsa = RSA.Create(2048);
        using var other = RSA.Create(2048);
        var padding = alg == "PS256" ? RSASignaturePadding.Pss : RSASignaturePadding.Pkcs1;
        var signingInput = Base64Url.Encode($"{{\"alg\":\"{alg}\",\"typ\":\"JWT\"}}") + "." + Base64Url.Encode("{\"sub\":\"x\"}");
        var sig = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, padding);

        Assert.True(Jws.Verify(Jws.Decode($"{signingInput}.{Base64Url.Encode(sig)}"), rsa));
        Assert.False(Jws.Verify(Jws.Decode($"{signingInput}.{Base64Url.Encode(sig)}"), other));
        sig[10] ^= 1;
        Assert.False(Jws.Verify(Jws.Decode($"{signingInput}.{Base64Url.Encode(sig)}"), rsa));
    }

    [Theory]
    [InlineData("none")]
    [InlineData("HS256")]
    [InlineData("RS512")]
    public void Other_algorithms_are_refused(string alg)
    {
        using var rsa = RSA.Create(2048);
        var signingInput = Base64Url.Encode($"{{\"alg\":\"{alg}\"}}") + "." + Base64Url.Encode("{\"sub\":\"x\"}");
        var sig = rsa.SignData(Encoding.ASCII.GetBytes(signingInput), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Assert.False(Jws.Verify(Jws.Decode($"{signingInput}.{Base64Url.Encode(sig)}"), rsa));
    }
}
