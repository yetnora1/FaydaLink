using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ReadyLink.Connector.Jose;
using ReadyLink.Portal.Services;

namespace ReadyLink.Tests;

public class RulesTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    [Theory]
    [InlineData("https://bank.example/callback", false)]
    [InlineData("http://localhost:3000/callback", false)]
    [InlineData("http://127.0.0.1:8080/cb", false)]
    [InlineData("https://bank.example/callback", true)]
    public void Accepts_good_return_addresses(string uri, bool production) =>
        Assert.Single(Rules.RedirectUris(new[] { uri }, production));

    [Theory]
    [InlineData("http://bank.example/callback", false, "must use https")]
    [InlineData("https://*.bank.example/cb", false, "wildcards")]
    [InlineData("https://bank.example/cb#x", false, "fragments")]
    [InlineData("bank.example/cb", false, "full web address")]
    [InlineData("http://localhost:3000/cb", true, "local machine")]
    [InlineData("https://user@bank.example/cb", false, "user name")]
    public void Rejects_bad_return_addresses(string uri, bool production, string expected)
    {
        var ex = Assert.Throws<PortalException>(() => Rules.RedirectUris(new[] { uri }, production));
        Assert.Contains(expected, ex.Message);
    }

    [Fact]
    public void Rejects_duplicates_and_too_many_addresses()
    {
        Assert.Throws<PortalException>(() => Rules.RedirectUris(new[] { "https://a.example/cb", "https://a.example/cb" }, false));
        Assert.Throws<PortalException>(() => Rules.RedirectUris(Enumerable.Range(0, 6).Select(i => $"https://a.example/{i}"), false));
    }

    [Fact]
    public void Refuses_a_private_key_with_a_clear_message()
    {
        var key = RsaJwk.Generate();
        var ex = Assert.Throws<PortalException>(() => Rules.CheckPublicKey(key.ToJson(), null, Now));
        Assert.Contains("private key", ex.Message);
        Assert.Throws<PortalException>(() => Rules.CheckPublicKey(key.ToPrivatePem(), null, Now));
    }

    [Fact]
    public void Accepts_a_public_key_and_normalises_it()
    {
        var key = RsaJwk.Generate();
        var r = Rules.CheckPublicKey(key.ToPublicPem(), null, Now);
        Assert.False(r.PublicJwk.HasPrivateKey);
        Assert.Equal("sig", r.PublicJwk.Use);
        Assert.Equal("RS256", r.PublicJwk.Alg);
        Assert.Equal(r.PublicJwk.ComputeThumbprint(), r.PublicJwk.Kid);
    }

    [Fact]
    public void Rejects_small_keys()
    {
        using var rsa = RSA.Create(1024);
        var small = RsaJwk.FromRsa(rsa, includePrivate: false);
        var ex = Assert.Throws<PortalException>(() => Rules.CheckPublicKey(small.ToJson(), null, Now));
        Assert.Contains("2048", ex.Message);
    }

    [Fact]
    public void Checks_that_the_certificate_holds_the_same_key()
    {
        using var rsa = RSA.Create(2048);
        var cert = new CertificateRequest("CN=Bank", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(Now.AddDays(-1), Now.AddYears(1)).ExportCertificatePem();
        var matching = RsaJwk.FromRsa(rsa, includePrivate: false).ToJson();
        var other = RsaJwk.Generate().PublicOnly().ToJson();

        var ok = Rules.CheckPublicKey(matching, cert, Now);
        Assert.Equal("CN=Bank", ok.CertificateSubject);

        var ex = Assert.Throws<PortalException>(() => Rules.CheckPublicKey(other, cert, Now));
        Assert.Equal("certificate", ex.Field);

        var certOnly = Rules.CheckPublicKey(null, cert, Now);
        Assert.True(certOnly.PublicJwk.SamePublicKey(RsaJwk.Parse(matching)));
    }

    [Fact]
    public void Rejects_an_expired_certificate()
    {
        using var rsa = RSA.Create(2048);
        var cert = new CertificateRequest("CN=Old", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(Now.AddYears(-2), Now.AddDays(-1)).ExportCertificatePem();
        var ex = Assert.Throws<PortalException>(() => Rules.CheckPublicKey(null, cert, Now));
        Assert.Contains("expired", ex.Message);
    }

    [Fact]
    public void Standard_requests_from_licensed_institutions_are_approved_automatically()
    {
        Assert.True(Rules.PreviewAccess("Bank", new[] { "name", "birthdate" }, new[] { "otp" }).AutoApproved);

        var photo = Rules.PreviewAccess("Bank", new[] { "name", "picture" }, new[] { "otp" });
        Assert.False(photo.AutoApproved);
        Assert.Contains(photo.Reasons, r => r.Contains("photo"));

        Assert.False(Rules.PreviewAccess("Bank", new[] { "name" }, new[] { "biometrics" }).AutoApproved);
        Assert.False(Rules.PreviewAccess("Government", new[] { "name" }, new[] { "otp" }).AutoApproved);
    }
}
