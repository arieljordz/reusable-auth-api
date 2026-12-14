using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using OpenIddict.Server;
using ReusableAuth.Infrastructure.OpenIddict;
using ReusableAuth.Infrastructure.Security;
using ReusableAuth.UnitTests.TestDoubles;
using Options = Microsoft.Extensions.Options.Options;

namespace ReusableAuth.UnitTests.Infrastructure;

/// <summary>Signing key rotation rules and the data protection key settings.</summary>
public sealed class KeyManagementTests : IDisposable
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);

    private readonly string _directory = Directory.CreateTempSubdirectory("reusableauth-unit-keys-").FullName;

    public void Dispose() => Directory.Delete(_directory, recursive: true);

    [Fact]
    public void ExpiredCertificates_AreSkipped_AndUpcomingOnesKept()
    {
        var options = Configure(
            signing: [Certificate(Now.AddDays(-400), Now.AddDays(-1)), Certificate(Now.AddDays(-1), Now.AddDays(300)), Certificate(Now.AddDays(10), Now.AddDays(400))],
            encryption: [Certificate(Now.AddDays(-1), Now.AddDays(300))]);

        Assert.Equal(2, options.SigningCredentials.Count);
        Assert.Single(options.EncryptionCredentials);
    }

    [Fact]
    public void AtLeastOneCertificate_MustBeValidNow()
    {
        var exception = Assert.Throws<InvalidOperationException>(() => Configure(
            signing: [Certificate(Now.AddDays(-400), Now.AddDays(-1)), Certificate(Now.AddDays(10), Now.AddDays(400))],
            encryption: [Certificate(Now.AddDays(-1), Now.AddDays(300))]));

        Assert.Contains("No signing certificate", exception.Message);
    }

    [Fact]
    public void DataProtectionCertificate_IsRequiredOutsideDevelopment()
    {
        var errors = DataProtectionSettingsValidator.GetErrors(new DataProtectionSettings(), isDevelopment: false).ToList();

        Assert.Contains(errors, e => e.Contains("DataProtection:Certificate is required"));
        Assert.Empty(DataProtectionSettingsValidator.GetErrors(new DataProtectionSettings(), isDevelopment: true));
    }

    [Fact]
    public void DataProtectionCertificates_NeedExactlyOneOfPathOrThumbprint()
    {
        var settings = new DataProtectionSettings
        {
            Certificate = new CertificateSettings { Path = "keys/dp.pfx" },
            PreviousCertificates = [new CertificateSettings { Path = "keys/old.pfx", Thumbprint = "ABCDEF" }],
        };

        Assert.Contains(
            DataProtectionSettingsValidator.GetErrors(settings, isDevelopment: false),
            e => e.Contains("exactly one of Path or Thumbprint"));
    }

    [Fact]
    public void KeysEncryptedWithAPreviousCertificate_StillDecrypt()
    {
        var oldPath = Certificate(Now.AddDays(-100), Now.AddDays(100));
        var newPath = Certificate(Now.AddDays(-1), Now.AddDays(300));
        var plaintext = System.Xml.Linq.XElement.Parse("<key><secret>value</secret></key>");

        var encrypted = new CertificateKeyEncryptor(Load(oldPath), NullLoggerFactory.Instance).Encrypt(plaintext);
        Assert.Equal(typeof(CertificateKeyDecryptor), encrypted.DecryptorType);
        Assert.DoesNotContain("value", encrypted.EncryptedElement.ToString());

        // After rotation: the new certificate encrypts, the old one is kept in PreviousCertificates.
        var rotated = Decryptor(new DataProtectionSettings
        {
            Certificate = new CertificateSettings { Path = newPath },
            PreviousCertificates = [new CertificateSettings { Path = oldPath }],
        });
        Assert.Equal(plaintext.ToString(), rotated.Decrypt(encrypted.EncryptedElement).ToString());

        // Without it, the key cannot be read.
        var withoutOld = Decryptor(new DataProtectionSettings { Certificate = new CertificateSettings { Path = newPath } });
        Assert.Throws<CryptographicException>(() => withoutOld.Decrypt(encrypted.EncryptedElement));
    }

    private OpenIddictServerOptions Configure(string[] signing, string[] encryption)
    {
        var settings = new OpenIddictServerSettings
        {
            KeySource = SigningKeySource.Certificates,
            SigningCertificates = [.. signing.Select(path => new CertificateSettings { Path = path })],
            EncryptionCertificates = [.. encryption.Select(path => new CertificateSettings { Path = path })],
        };

        var options = new OpenIddictServerOptions();
        new ConfigureOpenIddictServerOptions(
                Options.Create(settings), new TestEnvironment(_directory), new FixedTimeProvider(Now),
                NullLogger<ConfigureOpenIddictServerOptions>.Instance)
            .Configure(options);
        return options;
    }

    private CertificateKeyDecryptor Decryptor(DataProtectionSettings settings)
    {
        var certificates = new DataProtectionCertificates(Options.Create(settings), new TestEnvironment(_directory));
        return new CertificateKeyDecryptor(new SingleServiceProvider(certificates));
    }

    private string Certificate(DateTimeOffset notBefore, DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=ReusableAuth Unit Test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(notBefore, notAfter);

        var path = Path.Combine(_directory, $"{Guid.NewGuid():N}.pfx");
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pfx));
        return path;
    }

    private static X509Certificate2 Load(string path) => X509CertificateLoader.LoadPkcs12FromFile(path, password: null);

    private sealed class TestEnvironment(string contentRoot) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = Environments.Production;
        public string ApplicationName { get; set; } = "ReusableAuth.UnitTests";
        public string ContentRootPath { get; set; } = contentRoot;
        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }

    private sealed class SingleServiceProvider(DataProtectionCertificates certificates) : IServiceProvider
    {
        public object? GetService(Type serviceType) => serviceType == typeof(DataProtectionCertificates) ? certificates : null;
    }
}
