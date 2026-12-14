namespace ReusableAuth.Infrastructure.OpenIddict;

public enum OidcClientType
{
    /// <summary>Browser and mobile apps: cannot keep a secret, so they authenticate with PKCE only.</summary>
    Public = 0,

    /// <summary>Server-side apps and services that can keep a client secret.</summary>
    Confidential = 1,
}

public enum OidcConsentType
{
    /// <summary>The user is asked once per client and scope set; the answer is remembered.</summary>
    Explicit = 0,

    /// <summary>No consent screen. Only for first-party applications.</summary>
    Implicit = 1,

    /// <summary>Only users an administrator has already authorized may sign in to the client.</summary>
    External = 2,
}

public enum OidcGrantType
{
    AuthorizationCode = 0,
    RefreshToken = 1,
    ClientCredentials = 2,
}

/// <summary>
/// A client application registered from configuration ("OpenIddict:Clients:{clientId}"). Meant for development and
/// for bootstrapping first-party clients; the client management API (Phase 6) manages the rest.
/// </summary>
public sealed class OidcClientDefinition
{
    public string? DisplayName { get; set; }

    public OidcClientType ClientType { get; set; } = OidcClientType.Public;

    /// <summary>Confidential clients only. Supply it through secrets or environment variables; stored hashed.</summary>
    public string? ClientSecret { get; set; }

    public OidcConsentType ConsentType { get; set; } = OidcConsentType.Explicit;

    public List<OidcGrantType> GrantTypes { get; set; } = [];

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
