using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace ReusableAuth.IntegrationTests.Infrastructure;

/// <summary>Self-signed signing and encryption certificates, for hosts that run outside Development.</summary>
public static class TestCertificates
{
    private static readonly Lazy<(string Signing, string Encryption)> Files = new(() =>
    {
        var directory = Directory.CreateTempSubdirectory("reusableauth-test-keys-").FullName;
        return (Create(directory, "signing.pfx", X509KeyUsageFlags.DigitalSignature),
                Create(directory, "encryption.pfx", X509KeyUsageFlags.KeyEncipherment));
    });

    public const string Password = "test-certificate-password";

    /// <summary>A copy of the host running as Production, with certificate-based keys configured.</summary>
    public static WebApplicationFactory<Program> AsProduction(this WebApplicationFactory<Program> factory) =>
        factory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Production");
            builder.ConfigureAppConfiguration((_, configuration) => configuration.AddInMemoryCollection(
                new Dictionary<string, string?>
                {
                    ["OpenIddict:Server:KeySource"] = "Certificates",
                    ["OpenIddict:Server:SigningCertificates:0:Path"] = Files.Value.Signing,
                    ["OpenIddict:Server:SigningCertificates:0:Password"] = Password,
                    ["OpenIddict:Server:EncryptionCertificates:0:Path"] = Files.Value.Encryption,
                    ["OpenIddict:Server:EncryptionCertificates:0:Password"] = Password,
                }));
        });

    private static string Create(string directory, string fileName, X509KeyUsageFlags usage)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN=ReusableAuth Test {fileName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, critical: true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));

        var path = Path.Combine(directory, fileName);
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, Password));
        return path;
    }
}
