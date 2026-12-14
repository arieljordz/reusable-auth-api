using System.Security.Cryptography.X509Certificates;
using ReusableAuth.Infrastructure.OpenIddict;

namespace ReusableAuth.Infrastructure.Security;

/// <summary>Loads RSA certificates (with private key) from a PFX file or the certificate store.</summary>
internal static class CertificateLoader
{
    private static X509KeyStorageFlags KeyStorageFlags =>
        OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;

    /// <summary>Loads the certificate; the caller decides what its validity period allows.</summary>
    public static X509Certificate2 Load(CertificateSettings settings, string contentRootPath)
    {
        X509Certificate2 certificate;
        if (!string.IsNullOrWhiteSpace(settings.Path))
        {
            var path = Path.Combine(contentRootPath, settings.Path);
            certificate = X509CertificateLoader.LoadPkcs12FromFile(path, settings.Password, KeyStorageFlags);
        }
        else
        {
            using var store = new X509Store(StoreName.My, settings.StoreLocation);
            store.Open(OpenFlags.ReadOnly);
            certificate = store.Certificates
                    .Find(X509FindType.FindByThumbprint, settings.Thumbprint!, validOnly: false)
                    .OfType<X509Certificate2>()
                    .SingleOrDefault()
                ?? throw new InvalidOperationException(
                    $"Certificate {settings.Thumbprint} was not found in {settings.StoreLocation}/My.");
        }

        if (!certificate.HasPrivateKey || certificate.GetRSAPrivateKey() is null)
        {
            throw new InvalidOperationException($"Certificate {certificate.Thumbprint} must contain an RSA private key.");
        }

        return certificate;
    }

    /// <summary>Loads a development certificate written by this application (no password).</summary>
    public static X509Certificate2 LoadUnprotectedPfx(string path) =>
        X509CertificateLoader.LoadPkcs12FromFile(path, password: null, KeyStorageFlags);

    public static bool IsExpired(this X509Certificate2 certificate, DateTimeOffset now) =>
        certificate.NotAfter.ToUniversalTime() <= now;

    public static bool IsNotYetValid(this X509Certificate2 certificate, DateTimeOffset now) =>
        certificate.NotBefore.ToUniversalTime() > now;
}
