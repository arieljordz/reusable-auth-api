using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Configuration;

namespace ReusableAuth.IntegrationTests.Infrastructure;

/// <summary>Self-signed signing and encryption certificates, for hosts that run outside Development.</summary>
public static class TestCertificates
{
    private static readonly Lazy<string> Directory = new(() =>
        System.IO.Directory.CreateTempSubdirectory("reusableauth-test-keys-").FullName);

    private static readonly Lazy<(string Signing, string Encryption, string DataProtection)> Files = new(() =>
        (Create("signing.pfx", X509KeyUsageFlags.DigitalSignature),
         Create("encryption.pfx", X509KeyUsageFlags.KeyEncipherment),
         Create("data-protection.pfx", X509KeyUsageFlags.KeyEncipherment)));

    public const string Password = "test-certificate-password";

    public static string SigningPath => Files.Value.Signing;

    /// <summary>A copy of the host running as Production, with certificate-based keys configured.</summary>
    public static WebApplicationFactory<Program> AsProduction(
        this WebApplicationFactory<Program> factory,
        IReadOnlyDictionary<string, string?>? extraSettings = null) =>
        factory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Production");
            builder.ConfigureAppConfiguration((_, configuration) =>
            {
                configuration.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["OpenIddict:Server:KeySource"] = "Certificates",
                    ["OpenIddict:Server:SigningCertificates:0:Path"] = Files.Value.Signing,
                    ["OpenIddict:Server:SigningCertificates:0:Password"] = Password,
                    ["OpenIddict:Server:EncryptionCertificates:0:Path"] = Files.Value.Encryption,
                    ["OpenIddict:Server:EncryptionCertificates:0:Password"] = Password,
                    ["DataProtection:Certificate:Path"] = Files.Value.DataProtection,
                    ["DataProtection:Certificate:Password"] = Password,
                });
                if (extraSettings is not null)
                {
                    configuration.AddInMemoryCollection(extraSettings);
                }
            });
        });

    /// <summary>Writes a new self-signed RSA certificate (PFX, <see cref="Password"/>) and returns its path.</summary>
    public static string Create(
        string fileName,
        X509KeyUsageFlags usage,
        DateTimeOffset? notBefore = null,
        DateTimeOffset? notAfter = null)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN=ReusableAuth Test {fileName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, critical: true));
        using var certificate = request.CreateSelfSigned(
            notBefore ?? DateTimeOffset.UtcNow.AddMinutes(-5), notAfter ?? DateTimeOffset.UtcNow.AddDays(30));

        var path = Path.Combine(Directory.Value, $"{Guid.NewGuid():N}-{fileName}");
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx, Password));
        return path;
    }

    public static string Thumbprint(string path) =>
        X509CertificateLoader.LoadPkcs12FromFile(path, Password).Thumbprint;
}
