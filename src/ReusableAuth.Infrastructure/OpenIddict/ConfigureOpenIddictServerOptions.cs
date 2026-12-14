using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>
/// Applies <see cref="OpenIddictServerSettings"/> to OpenIddict at runtime: issuer, token lifetimes, refresh token reuse
/// policy and the signing/encryption keys. Keys are RSA: tokens are signed with RS256, so any standard JWT library can
/// validate them from the published JWKS document.
/// </summary>
internal sealed class ConfigureOpenIddictServerOptions(
    IOptions<OpenIddictServerSettings> settings,
    IHostEnvironment environment,
    TimeProvider timeProvider) : IConfigureOptions<OpenIddictServerOptions>
{
    private const string DevelopmentSigningSubject = "ReusableAuth Development Signing";
    private const string DevelopmentEncryptionSubject = "ReusableAuth Development Encryption";

    public void Configure(OpenIddictServerOptions options)
    {
        var server = settings.Value;

        options.Issuer = server.Issuer;
        options.AccessTokenLifetime = server.AccessTokenLifetime;
        options.IdentityTokenLifetime = server.IdentityTokenLifetime;
        options.AuthorizationCodeLifetime = server.AuthorizationCodeLifetime;
        options.RefreshTokenLifetime = server.RefreshTokenLifetime;
        options.RefreshTokenReuseLeeway = server.RefreshTokenReuseLeeway > TimeSpan.Zero ? server.RefreshTokenReuseLeeway : null;

        // S256 only: "plain" PKCE offers no protection if the authorization request is observed.
        options.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain);

        switch (server.KeySource)
        {
            case SigningKeySource.Certificates:
                foreach (var certificate in server.SigningCertificates)
                {
                    options.SigningCredentials.Add(SigningCredentialsFor(LoadCertificate(certificate)));
                }

                foreach (var certificate in server.EncryptionCertificates)
                {
                    options.EncryptionCredentials.Add(EncryptingCredentialsFor(LoadCertificate(certificate)));
                }

                break;

            case SigningKeySource.Development:
                var directory = Path.Combine(environment.ContentRootPath, server.DevelopmentKeyDirectory);
                options.SigningCredentials.Add(SigningCredentialsFor(LoadOrCreateDevelopmentCertificate(
                    Path.Combine(directory, "signing.pfx"), DevelopmentSigningSubject, X509KeyUsageFlags.DigitalSignature)));
                options.EncryptionCredentials.Add(EncryptingCredentialsFor(LoadOrCreateDevelopmentCertificate(
                    Path.Combine(directory, "encryption.pfx"), DevelopmentEncryptionSubject, X509KeyUsageFlags.KeyEncipherment)));
                break;

            case SigningKeySource.Ephemeral:
                options.SigningCredentials.Add(new SigningCredentials(
                    new RsaSecurityKey(RSA.Create(2048)) { KeyId = Guid.NewGuid().ToString("N") }, SecurityAlgorithms.RsaSha256));
                options.EncryptionCredentials.Add(new EncryptingCredentials(
                    new RsaSecurityKey(RSA.Create(2048)) { KeyId = Guid.NewGuid().ToString("N") },
                    SecurityAlgorithms.RsaOAEP,
                    SecurityAlgorithms.Aes256CbcHmacSha512));
                break;
        }
    }

    private static SigningCredentials SigningCredentialsFor(X509Certificate2 certificate) =>
        new(new X509SecurityKey(certificate), SecurityAlgorithms.RsaSha256);

    private static EncryptingCredentials EncryptingCredentialsFor(X509Certificate2 certificate) =>
        new(new X509SecurityKey(certificate), SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512);

    private static X509KeyStorageFlags KeyStorageFlags =>
        OperatingSystem.IsMacOS() ? X509KeyStorageFlags.DefaultKeySet : X509KeyStorageFlags.EphemeralKeySet;

    private X509Certificate2 LoadCertificate(CertificateSettings settings)
    {
        X509Certificate2 certificate;
        if (!string.IsNullOrWhiteSpace(settings.Path))
        {
            var path = Path.Combine(environment.ContentRootPath, settings.Path);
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

        var now = timeProvider.GetUtcNow();
        if (certificate.NotAfter.ToUniversalTime() <= now || certificate.NotBefore.ToUniversalTime() > now)
        {
            throw new InvalidOperationException(
                $"Certificate {certificate.Thumbprint} is not currently valid ({certificate.NotBefore:u} - {certificate.NotAfter:u}).");
        }

        return certificate;
    }

    private X509Certificate2 LoadOrCreateDevelopmentCertificate(string path, string subject, X509KeyUsageFlags usage)
    {
        var now = timeProvider.GetUtcNow();
        if (File.Exists(path))
        {
            var existing = X509CertificateLoader.LoadPkcs12FromFile(path, password: null, KeyStorageFlags);
            if (existing.NotAfter.ToUniversalTime() > now.AddDays(7))
            {
                return existing;
            }
        }

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={subject}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(usage, critical: true));

        using var created = request.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(2));
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, created.Export(X509ContentType.Pfx));

        return X509CertificateLoader.LoadPkcs12FromFile(path, password: null, KeyStorageFlags);
    }
}
