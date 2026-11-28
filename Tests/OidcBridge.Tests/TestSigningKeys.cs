using System.Security.Cryptography;

namespace OidcBridge.Tests;

internal static class TestSigningKeys
{
    public static string Primary { get; } = Generate();

    public static string Secondary { get; } = Generate();

    private static string Generate()
    {
        using var rsa = RSA.Create(2048);
        return rsa.ExportPkcs8PrivateKeyPem();
    }
}
