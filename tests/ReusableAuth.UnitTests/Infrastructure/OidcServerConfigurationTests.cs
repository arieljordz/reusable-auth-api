using System.Security.Claims;
using OpenIddict.Abstractions;
using ReusableAuth.API.Configuration;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Infrastructure.OpenIddict;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.UnitTests.Infrastructure;

public sealed class OidcServerConfigurationTests
{
    private static OpenIddictServerSettings WithCertificates() => new()
    {
        KeySource = SigningKeySource.Certificates,
        SigningCertificates = [new CertificateSettings { Path = "keys/signing.pfx" }],
        EncryptionCertificates = [new CertificateSettings { Thumbprint = "ABCDEF" }],
    };

    [Fact]
    public void Certificates_AreAcceptedEverywhere()
    {
        Assert.Empty(OpenIddictServerSettingsValidator.GetErrors(WithCertificates(), isDevelopment: false));
    }

    [Theory]
    [InlineData(SigningKeySource.Development)]
    [InlineData(SigningKeySource.Ephemeral)]
    public void GeneratedKeys_AreDevelopmentOnly(SigningKeySource source)
    {
        var settings = new OpenIddictServerSettings { KeySource = source };

        Assert.Empty(OpenIddictServerSettingsValidator.GetErrors(settings, isDevelopment: true));
        Assert.Contains(OpenIddictServerSettingsValidator.GetErrors(settings, isDevelopment: false),
            error => error.Contains("only allowed in Development"));
    }

    [Fact]
    public void CertificatesSource_RequiresSigningAndEncryptionCertificates()
    {
        var errors = OpenIddictServerSettingsValidator.GetErrors(new OpenIddictServerSettings(), isDevelopment: false).ToList();

        Assert.Contains(errors, error => error.Contains("SigningCertificates"));
        Assert.Contains(errors, error => error.Contains("EncryptionCertificates"));
    }

    [Fact]
    public void Certificate_NeedsExactlyOneOfPathOrThumbprint()
    {
        var settings = WithCertificates();
        settings.SigningCertificates[0].Thumbprint = "ABCDEF";

        Assert.Contains(OpenIddictServerSettingsValidator.GetErrors(settings, isDevelopment: false),
            error => error.Contains("exactly one of Path or Thumbprint"));
    }

    [Theory]
    [InlineData("https://id.example.com/", true)]
    [InlineData("http://localhost:5139/", true)]
    [InlineData("http://id.example.com/", false)]
    [InlineData("https://id.example.com/?tenant=a", false)]
    public void Issuer_MustBeHttps(string issuer, bool valid)
    {
        var settings = WithCertificates();
        settings.Issuer = new Uri(issuer);

        Assert.Equal(valid, !OpenIddictServerSettingsValidator.GetErrors(settings, isDevelopment: false).Any());
    }

    [Theory]
    [InlineData("https://app.example.com", true)]
    [InlineData("https://app.example.com:8443", true)]
    [InlineData("http://localhost:5173", true)]
    [InlineData("http://app.example.com", false)]
    [InlineData("https://app.example.com/", false)]
    [InlineData("https://app.example.com/path", false)]
    [InlineData("https://*.example.com", false)]
    [InlineData("*", false)]
    public void CorsOrigins_MustBeExact(string origin, bool valid) =>
        Assert.Equal(valid, ProtocolCorsOptions.IsValidOrigin(origin));

    private static ClaimsIdentity Identity(params string[] scopes)
    {
        var identity = new ClaimsIdentity("test");
        identity.SetScopes(scopes);
        return identity;
    }

    private static string[] Destinations(ClaimsIdentity identity, string type, string value = "x")
    {
        // AddClaim stores a copy bound to the identity; destinations are computed on that copy, as OpenIddict does.
        identity.AddClaim(new Claim(type, value));
        return [.. OidcClaims.GetDestinations(identity.FindFirst(type)!)];
    }

    [Fact]
    public void SubjectAndSession_GoIntoBothTokens()
    {
        var identity = Identity(Scopes.OpenId);

        Assert.Equal([OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken],
            Destinations(identity, Claims.Subject));
        Assert.Equal([OpenIddictConstants.Destinations.AccessToken, OpenIddictConstants.Destinations.IdentityToken],
            Destinations(identity, AuthClaimTypes.SessionId));
        Assert.Equal([OpenIddictConstants.Destinations.IdentityToken], Destinations(identity, Claims.AuthenticationTime));
    }

    [Theory]
    [InlineData(Claims.Email, Scopes.Email)]
    [InlineData(Claims.EmailVerified, Scopes.Email)]
    [InlineData(Claims.Name, Scopes.Profile)]
    [InlineData(Claims.GivenName, Scopes.Profile)]
    [InlineData(Claims.FamilyName, Scopes.Profile)]
    [InlineData(Claims.Role, Scopes.Roles)]
    public void PersonalDataAndRoles_OnlyTravelWithTheirScope(string claimType, string scope)
    {
        Assert.Empty(Destinations(Identity(Scopes.OpenId), claimType));
        Assert.Equal(2, Destinations(Identity(Scopes.OpenId, scope), claimType).Length);
    }

    [Fact]
    public void UnknownClaims_StayOutOfTokens()
    {
        var identity = Identity(Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Roles);

        Assert.Empty(Destinations(identity, "AspNet.Identity.SecurityStamp"));
        Assert.Empty(Destinations(identity, "custom"));
    }
}
