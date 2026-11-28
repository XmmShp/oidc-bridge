using Microsoft.Extensions.Options;
using System.Security.Cryptography;

namespace OidcBridge.Oidc;

internal static class OidcSigningKey
{
    public static RSA Load(OidcBridgeOptions options, string contentRoot)
    {
        var hasInlineKey = !string.IsNullOrWhiteSpace(options.SigningKey);
        var hasKeyPath = !string.IsNullOrWhiteSpace(options.SigningKeyPath);
        if (hasInlineKey == hasKeyPath)
        {
            throw InvalidOptions("Configure exactly one of SigningKey (private PEM) or SigningKeyPath (path to private PEM).");
        }

        ReadOnlySpan<char> pem = hasInlineKey ? options.SigningKey : ReadKeyFile(contentRoot, options.SigningKeyPath);
        if (!PemEncoding.TryFind(pem, out var block) ||
            !(pem[block.Label].SequenceEqual("PRIVATE KEY") || pem[block.Label].SequenceEqual("RSA PRIVATE KEY")) ||
            !pem[..block.Location.Start].Trim().IsEmpty || !pem[block.Location.End..].Trim().IsEmpty)
        {
            throw InvalidOptions("SigningKey or SigningKeyPath must contain one unencrypted RSA private key in PKCS#1 or PKCS#8 PEM format.");
        }

        var rsa = RSA.Create();
        try
        {
            rsa.ImportFromPem(pem);
            if (rsa.KeySize < 2048)
            {
                throw InvalidOptions("The signing RSA private key must be at least 2048 bits.");
            }

            return rsa;
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            rsa.Dispose();
            throw InvalidOptions("SigningKey or SigningKeyPath contains an invalid RSA private key.");
        }
        catch
        {
            rsa.Dispose();
            throw;
        }
    }

    private static string ReadKeyFile(string contentRoot, string path)
    {
        try
        {
            return File.ReadAllText(Path.Combine(contentRoot, path));
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            throw InvalidOptions("The signing key file specified by SigningKeyPath could not be read.");
        }
    }

    private static OptionsValidationException InvalidOptions(string message) =>
        new(nameof(OidcBridgeOptions), typeof(OidcBridgeOptions), [message]);
}
