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

/// <summary>
/// A scope that grants access to one of your own APIs (a resource server), bound from "OpenIddict:ApiScopes:{scope}".
/// Access tokens issued with the scope carry <see cref="Audience"/> in their "aud" claim, so that API can accept only
/// tokens meant for it.
/// </summary>
public sealed class OidcApiScopeDefinition
{
    /// <summary>Shown on the consent page, for example "Manage your orders".</summary>
    public string? DisplayName { get; set; }

    /// <summary>The "aud" value of tokens for the API. Defaults to the scope name.</summary>
    public string? Audience { get; set; }
}

/// <summary>
/// Bound from the "OpenIddict" section; client ids are the keys of "OpenIddict:Clients" and API scope names the keys of
/// "OpenIddict:ApiScopes".
/// </summary>
public sealed class OidcClientRegistrationOptions
{
    public const string SectionName = "OpenIddict";

    public Dictionary<string, OidcClientDefinition> Clients { get; set; } = new(StringComparer.Ordinal);

    public Dictionary<string, OidcApiScopeDefinition> ApiScopes { get; set; } = new(StringComparer.Ordinal);

    /// <summary>The "aud" value of tokens issued with a configured API scope.</summary>
    public string AudienceOf(string scope) =>
        ApiScopes.TryGetValue(scope, out var definition) && !string.IsNullOrWhiteSpace(definition.Audience)
            ? definition.Audience
            : scope;
}
