using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;
using ReusableAuth.Infrastructure.Security;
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
    TimeProvider timeProvider,
    ILogger<ConfigureOpenIddictServerOptions> logger) : IConfigureOptions<OpenIddictServerOptions>
{
    private const string DevelopmentSigningSubject = "ReusableAuth Development Signing";
    private const string DevelopmentEncryptionSubject = "ReusableAuth Development Encryption";

    /// <summary>How long before expiry a certificate is reported at startup.</summary>
    internal static readonly TimeSpan ExpiryWarning = TimeSpan.FromDays(30);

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
                foreach (var certificate in LoadUsable(server.SigningCertificates, "signing"))
                {
                    options.SigningCredentials.Add(SigningCredentialsFor(certificate));
                }

                foreach (var certificate in LoadUsable(server.EncryptionCertificates, "encryption"))
                {
                    options.EncryptionCredentials.Add(EncryptingCredentialsFor(certificate));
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

    /// <summary>
    /// Loads the configured certificates for key rotation. Expired ones are skipped with a warning, so an old certificate
    /// left in configuration does not stop the server. One that is not valid yet is kept: OpenIddict publishes it (signing
    /// keys appear in the JWKS document) but uses a currently valid one until it starts, so clients learn the new key
    /// before it signs anything. At least one must be valid now.
    /// </summary>
    private List<X509Certificate2> LoadUsable(IEnumerable<CertificateSettings> configured, string purpose)
    {
        var now = timeProvider.GetUtcNow();
        var usable = new List<X509Certificate2>();

        foreach (var settings in configured)
        {
            var certificate = CertificateLoader.Load(settings, environment.ContentRootPath);
            if (certificate.IsExpired(now))
            {
                logger.LogWarning(
                    "The {Purpose} certificate {Thumbprint} expired on {NotAfter:u} and is ignored. Remove it from OpenIddict:Server.",
                    purpose, certificate.Thumbprint, certificate.NotAfter.ToUniversalTime());
                continue;
            }

            if (certificate.IsNotYetValid(now))
            {
                logger.LogInformation(
                    "The {Purpose} certificate {Thumbprint} becomes valid on {NotBefore:u}; it takes over from then.",
                    purpose, certificate.Thumbprint, certificate.NotBefore.ToUniversalTime());
            }
            else if (certificate.NotAfter.ToUniversalTime() <= now.Add(ExpiryWarning))
            {
                logger.LogWarning(
                    "The {Purpose} certificate {Thumbprint} expires on {NotAfter:u}. Add its replacement now (see docs/SECURITY.md).",
                    purpose, certificate.Thumbprint, certificate.NotAfter.ToUniversalTime());
            }

            usable.Add(certificate);
        }

        if (!usable.Exists(certificate => !certificate.IsNotYetValid(now)))
        {
            throw new InvalidOperationException(
                $"No {purpose} certificate in OpenIddict:Server is currently valid. Configure one that is valid now.");
        }

        return usable;
    }

    private X509Certificate2 LoadOrCreateDevelopmentCertificate(string path, string subject, X509KeyUsageFlags usage)
    {
        var now = timeProvider.GetUtcNow();
        if (File.Exists(path))
        {
            var existing = CertificateLoader.LoadUnprotectedPfx(path);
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

        return CertificateLoader.LoadUnprotectedPfx(path);
    }
}
