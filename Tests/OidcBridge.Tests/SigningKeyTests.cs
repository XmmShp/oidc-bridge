using Microsoft.Extensions.Options;
using OidcBridge.Oidc;
using System.Security.Cryptography;
using System.Text.Json;

namespace OidcBridge.Tests;

public sealed class SigningKeyTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LoadPreservesTheProvidedRsaKey(bool usePkcs1)
    {
        using var source = RSA.Create();
        source.ImportFromPem(TestSigningKeys.Primary);
        var pem = usePkcs1 ? source.ExportRSAPrivateKeyPem() : source.ExportPkcs8PrivateKeyPem();

        using var loaded = OidcSigningKey.Load(new() { SigningKey = pem }, AppContext.BaseDirectory);

        Assert.Equal(source.ExportRSAPublicKey(), loaded.ExportRSAPublicKey());
        var data = "test payload"u8;
        var signature = loaded.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Assert.True(source.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public async Task StartupAcceptsAKeyFileAndPublishesItsPublicKey()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, TestSigningKeys.Primary);
            using var fromFile = new OidcBridgeFactory(signingKeyPath: path);
            using var inline = new OidcBridgeFactory();
            using var fileClient = fromFile.CreateClient();
            using var inlineClient = inline.CreateClient();

            var jwks = await fileClient.GetStringAsync("/dingtalk/jwks");
            Assert.Equal(await inlineClient.GetStringAsync("/dingtalk/jwks"), jwks);
            using var document = JsonDocument.Parse(jwks);
            Assert.False(document.RootElement.GetProperty("keys")[0].TryGetProperty("d", out _));
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void StartupRejectsLegacySeedsWithoutDisclosingTheValue()
    {
        const string LegacySeed = "a-test-secret-that-must-not-appear-in-validation";
        using var factory = new OidcBridgeFactory(signingKey: LegacySeed);

        var error = Assert.Throws<OptionsValidationException>(() => factory.CreateClient());

        Assert.Contains("RSA private key", error.Message);
        Assert.DoesNotContain(LegacySeed, error.ToString());
    }

    [Fact]
    public void LoadRejectsMissingConflictingOrUnreadableSources()
    {
        var missingPath = Path.Combine(Path.GetTempPath(), $"oidc-key-{Guid.NewGuid():N}.pem");
        Assert.Throws<OptionsValidationException>(() => OidcSigningKey.Load(new(), AppContext.BaseDirectory));
        Assert.Throws<OptionsValidationException>(() => OidcSigningKey.Load(
            new() { SigningKey = TestSigningKeys.Primary, SigningKeyPath = missingPath }, AppContext.BaseDirectory));
        var error = Assert.Throws<OptionsValidationException>(() => OidcSigningKey.Load(
            new() { SigningKeyPath = missingPath }, AppContext.BaseDirectory));
        Assert.DoesNotContain(missingPath, error.ToString());
    }

    [Fact]
    public void LoadRejectsUnsupportedAndWeakKeys()
    {
        using var weak = RSA.Create(1024);
        using var nonRsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var rsa = RSA.Create();
        rsa.ImportFromPem(TestSigningKeys.Primary);

        foreach (var pem in new[] { weak.ExportRSAPrivateKeyPem(), nonRsa.ExportPkcs8PrivateKeyPem(),
            rsa.ExportSubjectPublicKeyInfoPem(), $"{TestSigningKeys.Primary}\n{TestSigningKeys.Secondary}" })
        {
            Assert.Throws<OptionsValidationException>(() => OidcSigningKey.Load(new() { SigningKey = pem }, AppContext.BaseDirectory));
        }
    }
}
