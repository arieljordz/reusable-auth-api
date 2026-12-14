using System.ComponentModel.DataAnnotations;
using System.Security.Cryptography.X509Certificates;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>Where the token signing and encryption keys come from.</summary>
public enum SigningKeySource
{
    /// <summary>X.509 certificates from files or the certificate store. Required outside Development.</summary>
    Certificates = 0,

    /// <summary>Self-signed certificates generated once and kept under <see cref="OpenIddictServerSettings.DevelopmentKeyDirectory"/>.</summary>
    Development = 1,

    /// <summary>In-memory keys, new on every start (tests). Tokens stop validating after a restart.</summary>
    Ephemeral = 2,
}

/// <summary>A PFX file (<see cref="Path"/>, optional <see cref="Password"/>) or a certificate store entry (<see cref="Thumbprint"/>).</summary>
public sealed class CertificateSettings
{
    public string? Path { get; set; }

    /// <summary>PFX password. Supply it through secrets or environment variables, never appsettings.</summary>
    public string? Password { get; set; }

    public string? Thumbprint { get; set; }

    public StoreLocation StoreLocation { get; set; } = StoreLocation.CurrentUser;
}

/// <summary>OpenID Connect server settings, bound from "OpenIddict:Server".</summary>
public sealed class OpenIddictServerSettings
{
    public const string SectionName = "OpenIddict:Server";

    /// <summary>
    /// Public HTTPS base address of the identity provider, used as the "iss" claim. Set it in production (especially
    /// behind a proxy); when empty, it is inferred from each request's host.
    /// </summary>
    public Uri? Issuer { get; set; }

    [Range(typeof(TimeSpan), "00:01:00", "01:00:00")]
    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);

    [Range(typeof(TimeSpan), "00:01:00", "01:00:00")]
    public TimeSpan IdentityTokenLifetime { get; set; } = TimeSpan.FromMinutes(15);

    [Range(typeof(TimeSpan), "00:00:30", "00:10:00")]
    public TimeSpan AuthorizationCodeLifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Upper bound only: a refresh token also stops working when its sign-in session ends.</summary>
    [Range(typeof(TimeSpan), "00:05:00", "90.00:00:00")]
    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(14);

    /// <summary>
    /// How long an already-used refresh token is still accepted (for concurrent refreshes). Zero, the default, treats
    /// any second use as theft and revokes the whole token chain.
    /// </summary>
    [Range(typeof(TimeSpan), "00:00:00", "00:01:00")]
    public TimeSpan RefreshTokenReuseLeeway { get; set; } = TimeSpan.Zero;

    public SigningKeySource KeySource { get; set; } = SigningKeySource.Certificates;

    /// <summary>Relative to the content root. Used only with <see cref="SigningKeySource.Development"/>.</summary>
    public string DevelopmentKeyDirectory { get; set; } = "App_Data/keys";

    /// <summary>
    /// RSA certificates that sign tokens. List several to rotate keys: all are published in the JWKS document so
    /// tokens signed with any of them validate; OpenIddict chooses which valid one signs new tokens.
    /// </summary>
    public List<CertificateSettings> SigningCertificates { get; set; } = [];

    /// <summary>RSA certificates that encrypt authorization codes and refresh tokens (readable only by this server).</summary>
    public List<CertificateSettings> EncryptionCertificates { get; set; } = [];
}
