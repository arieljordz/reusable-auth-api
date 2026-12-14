using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ReusableAuth.Infrastructure.OpenIddict;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Security;

/// <summary>
/// ASP.NET Core Data Protection settings (section "DataProtection"). Data protection keys encrypt the session and
/// antiforgery cookies and the email verification and password reset links. They are stored in the database so every
/// instance shares them and they survive redeployments.
/// </summary>
public sealed class DataProtectionSettings
{
    public const string SectionName = "DataProtection";

    /// <summary>
    /// Encrypts the keys at rest in the database. Required outside Development. To rotate it, move the old certificate
    /// to <see cref="PreviousCertificates"/> and keep it there until every key it encrypted has expired.
    /// </summary>
    public CertificateSettings? Certificate { get; set; }

    /// <summary>Earlier certificates, kept only to read keys they encrypted.</summary>
    public List<CertificateSettings> PreviousCertificates { get; set; } = [];

    /// <summary>How long a key is used for new data before a new one is created. Older keys still decrypt.</summary>
    [Range(typeof(TimeSpan), "7.00:00:00", "365.00:00:00")]
    public TimeSpan KeyLifetime { get; set; } = TimeSpan.FromDays(90);
}

internal sealed class DataProtectionSettingsValidator(IHostEnvironment environment) : IValidateOptions<DataProtectionSettings>
{
    public ValidateOptionsResult Validate(string? name, DataProtectionSettings options)
    {
        var errors = GetErrors(options, environment.IsDevelopment()).ToList();
        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }

    internal static IEnumerable<string> GetErrors(DataProtectionSettings options, bool isDevelopment)
    {
        if (options.Certificate is null && !isDevelopment)
        {
            yield return "DataProtection:Certificate is required outside Development: data protection keys are stored in " +
                         "the database and must be encrypted at rest.";
        }

        foreach (var certificate in options.PreviousCertificates.Prepend(options.Certificate).OfType<CertificateSettings>())
        {
            if (string.IsNullOrWhiteSpace(certificate.Path) == string.IsNullOrWhiteSpace(certificate.Thumbprint))
            {
                yield return "Each DataProtection certificate needs exactly one of Path or Thumbprint.";
                break;
            }
        }
    }
}

/// <summary>The certificates from <see cref="DataProtectionSettings"/>, loaded once.</summary>
internal sealed class DataProtectionCertificates
{
    private readonly Lazy<X509Certificate2?> _current;
    private readonly Lazy<IReadOnlyList<X509Certificate2>> _all;

    public DataProtectionCertificates(IOptions<DataProtectionSettings> settings, IHostEnvironment environment)
    {
        _current = new(() => settings.Value.Certificate is { } current
            ? CertificateLoader.Load(current, environment.ContentRootPath)
            : null);
        _all = new(() =>
        [
            .. Current is { } certificate ? [certificate] : Array.Empty<X509Certificate2>(),
            .. settings.Value.PreviousCertificates.Select(previous => CertificateLoader.Load(previous, environment.ContentRootPath)),
        ]);
    }

    /// <summary>Encrypts new keys. Null in Development when none is configured.</summary>
    public X509Certificate2? Current => _current.Value;

    /// <summary>Every certificate that may have encrypted a stored key.</summary>
    public IReadOnlyList<X509Certificate2> All => _all.Value;
}

/// <summary>Applies <see cref="DataProtectionSettings"/>: key lifetime and the certificate that encrypts new keys.</summary>
internal sealed class ConfigureDataProtectionKeys(
    IOptions<DataProtectionSettings> settings,
    DataProtectionCertificates certificates,
    ILoggerFactory loggerFactory) : IConfigureOptions<KeyManagementOptions>
{
    public void Configure(KeyManagementOptions options)
    {
        options.NewKeyLifetime = settings.Value.KeyLifetime;

        if (certificates.Current is { } certificate)
        {
            options.XmlEncryptor = new CertificateKeyEncryptor(certificate, loggerFactory);
        }
        else
        {
            loggerFactory.CreateLogger<ConfigureDataProtectionKeys>().LogWarning(
                "DataProtection:Certificate is not set: data protection keys are stored unencrypted. Development only.");
        }
    }
}

/// <summary>
/// Encrypts keys with ASP.NET Core's own certificate encryptor, but names <see cref="CertificateKeyDecryptor"/> as the
/// decryptor, so keys can be read with certificates loaded from files (the built-in decryptor only takes certificates
/// registered at startup or found in the certificate store).
/// </summary>
public sealed class CertificateKeyEncryptor(X509Certificate2 certificate, ILoggerFactory loggerFactory) : IXmlEncryptor
{
    private readonly CertificateXmlEncryptor _inner = new(certificate, loggerFactory);

    public EncryptedXmlInfo Encrypt(XElement plaintextElement) =>
        new(_inner.Encrypt(plaintextElement).EncryptedElement, typeof(CertificateKeyDecryptor));
}

/// <summary>Decrypts keys written by <see cref="CertificateKeyEncryptor"/> with the current or a previous certificate.</summary>
public sealed class CertificateKeyDecryptor(IServiceProvider services) : IXmlDecryptor
{
    public XElement Decrypt(XElement encryptedElement)
    {
        var certificates = services.GetRequiredService<DataProtectionCertificates>().All;

        var document = new XmlDocument { PreserveWhitespace = true };
        using (var reader = encryptedElement.CreateReader())
        {
            document.Load(reader);
        }

        new CertificateEncryptedXml(document, certificates).DecryptDocument();

        using var subtree = document.DocumentElement!.CreateNavigator()!.ReadSubtree();
        return XElement.Load(subtree);
    }

    private sealed class CertificateEncryptedXml(XmlDocument document, IReadOnlyList<X509Certificate2> certificates)
        : EncryptedXml(document)
    {
        public override byte[]? DecryptEncryptedKey(EncryptedKey encryptedKey)
        {
            foreach (var clause in encryptedKey.KeyInfo.OfType<KeyInfoX509Data>())
            {
                foreach (var embedded in clause.Certificates?.OfType<X509Certificate2>() ?? [])
                {
                    var match = certificates.FirstOrDefault(c =>
                        string.Equals(c.Thumbprint, embedded.Thumbprint, StringComparison.OrdinalIgnoreCase));
                    if (match?.GetRSAPrivateKey() is { } rsa)
                    {
                        using (rsa)
                        {
                            return DecryptKey(
                                encryptedKey.CipherData.CipherValue!, rsa,
                                encryptedKey.EncryptionMethod?.KeyAlgorithm == XmlEncRSAOAEPUrl);
                        }
                    }
                }
            }

            throw new CryptographicException(
                "No configured DataProtection certificate can decrypt this key. Keep the certificate that encrypted it in " +
                "DataProtection:PreviousCertificates until the key has expired.");
        }
    }
}

internal static class DataProtectionServiceCollectionExtensions
{
    public static IServiceCollection AddPersistedDataProtection(this IServiceCollection services)
    {
        services.AddOptions<DataProtectionSettings>()
            .BindConfiguration(DataProtectionSettings.SectionName)
            // An empty section (for example, blanked by an environment variable) means "not configured".
            .PostConfigure(options =>
            {
                if (options.Certificate is { } certificate
                    && string.IsNullOrWhiteSpace(certificate.Path) && string.IsNullOrWhiteSpace(certificate.Thumbprint))
                {
                    options.Certificate = null;
                }
            })
            .ValidateDataAnnotations()
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<DataProtectionSettings>, DataProtectionSettingsValidator>());

        services.AddDataProtection()
            .SetApplicationName("ReusableAuth")
            .PersistKeysToDbContext<ApplicationDbContext>();

        services.AddSingleton<DataProtectionCertificates>();
        services.AddSingleton<IConfigureOptions<KeyManagementOptions>, ConfigureDataProtectionKeys>();

        return services;
    }
}
