using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>
/// A client application registration: bound from configuration ("OpenIddict:Clients:{clientId}") for development and
/// first-party clients, or built from a client management API request.
/// </summary>
public sealed class OidcClientDefinition
{
    public string? DisplayName { get; set; }

    public ClientType ClientType { get; set; } = ClientType.Public;

    /// <summary>Confidential clients only. Supply it through secrets or environment variables; stored hashed.</summary>
    public string? ClientSecret { get; set; }

    public ClientConsentType ConsentType { get; set; } = ClientConsentType.Explicit;

    public List<ClientGrantType> GrantTypes { get; set; } = [];

    /// <summary>Exact redirect URIs; no wildcards.</summary>
    public List<string> RedirectUris { get; set; } = [];

    public List<string> PostLogoutRedirectUris { get; set; } = [];

    public List<string> Scopes { get; set; } = [];
}

/// <summary>Bound from the "OpenIddict" section; client ids are the keys of "OpenIddict:Clients".</summary>
public sealed class OidcClientRegistrationOptions
{
    public const string SectionName = "OpenIddict";

    public Dictionary<string, OidcClientDefinition> Clients { get; set; } = new(StringComparer.Ordinal);
}
