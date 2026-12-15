using ReusableAuth.Domain.Enums;
using System.Collections.Frozen;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>A problem with a client registration and the request field (camelCase) it concerns.</summary>
public readonly record struct ClientRuleViolation(string Field, string Message);

/// <summary>Fails startup with every problem in the configured clients.</summary>
internal sealed class OidcClientRegistrationValidator : IValidateOptions<OidcClientRegistrationOptions>
{
    public ValidateOptionsResult Validate(string? name, OidcClientRegistrationOptions options)
    {
        var apiScopes = options.ApiScopes.Keys.ToHashSet(StringComparer.Ordinal);
        var errors = OidcClientRules.ValidateApiScopes(options)
            .Concat(options.Clients.SelectMany(client => OidcClientRules.Validate(client.Key, client.Value, apiScopes)))
            .ToList();
        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);
    }
}

/// <summary>
/// Validation of client registrations and their translation into OpenIddict application descriptors.
/// Shared by configuration-based seeding now and the client management API later.
/// </summary>
public static partial class OidcClientRules
{
    public const int MinimumSecretLength = 32;

    public static readonly FrozenSet<string> SupportedScopes = new[]
    {
        Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Roles, Scopes.OfflineAccess, OidcConstants.ApiScope,
        OidcConstants.PermissionsScope,
    }.ToFrozenSet(StringComparer.Ordinal);

    /// <summary>Scopes that describe a signed-in user, so they need the authorization code flow.</summary>
    private static readonly FrozenSet<string> UserScopes = new[]
    {
        Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Roles, Scopes.OfflineAccess, OidcConstants.PermissionsScope,
    }.ToFrozenSet(StringComparer.Ordinal);

    [GeneratedRegex("^[a-z0-9][a-z0-9._-]{2,99}$", RegexOptions.CultureInvariant)]
    private static partial Regex ClientIdPattern();

    /// <summary>API scope names and audiences: lowercase identifiers such as "orders.api" or "orders-api".</summary>
    [GeneratedRegex("^[a-z0-9][a-z0-9._:-]{2,99}$", RegexOptions.CultureInvariant)]
    private static partial Regex ApiScopePattern();

    /// <summary>Startup form: one message per problem, naming the client.</summary>
    public static IReadOnlyList<string> Validate(
        string clientId, OidcClientDefinition client, IReadOnlySet<string>? apiScopes = null) =>
        Check(clientId, client, apiScopes).Select(violation => $"Client '{clientId}': {violation.Message}").ToList();

    /// <summary>Problems with the configured API scopes ("OpenIddict:ApiScopes").</summary>
    public static IEnumerable<string> ValidateApiScopes(OidcClientRegistrationOptions options)
    {
        foreach (var scope in options.ApiScopes.Keys)
        {
            if (!ApiScopePattern().IsMatch(scope))
            {
                yield return $"API scope '{scope}': the name must be 3-100 lowercase letters, digits, '.', '_', ':' or '-'.";
            }
            else if (SupportedScopes.Contains(scope))
            {
                yield return $"API scope '{scope}': the name is reserved by ReusableAuth.";
            }

            var audience = options.AudienceOf(scope);
            if (!ApiScopePattern().IsMatch(audience))
            {
                yield return $"API scope '{scope}': the audience must be 3-100 lowercase letters, digits, '.', '_', ':' or '-'.";
            }
            else if (audience == OidcConstants.ApiAudience)
            {
                yield return $"API scope '{scope}': the audience '{audience}' is reserved for the ReusableAuth management API.";
            }
        }
    }

    /// <summary>Every problem with a registration, with the request field it concerns (camelCase).</summary>
    public static IReadOnlyList<ClientRuleViolation> Check(
        string clientId, OidcClientDefinition client, IReadOnlySet<string>? apiScopes = null)
    {
        var errors = new List<ClientRuleViolation>();
        void Error(string field, string message) => errors.Add(new ClientRuleViolation(field, message));

        if (!ClientIdPattern().IsMatch(clientId))
        {
            Error(Fields.ClientId, "The client id must be 3-100 lowercase letters, digits, '.', '_' or '-', starting with a letter or digit.");
        }

        var grants = client.GrantTypes.ToHashSet();
        var usesCode = grants.Contains(ClientGrantType.AuthorizationCode);

        if (grants.Count == 0)
        {
            Error(Fields.GrantTypes, "At least one grant type is required.");
        }

        if (client.ClientType == ClientType.Public)
        {
            if (!string.IsNullOrEmpty(client.ClientSecret))
            {
                Error(Fields.ClientSecret, "Public clients must not have a client secret.");
            }

            if (grants.Contains(ClientGrantType.ClientCredentials))
            {
                Error(Fields.GrantTypes, "Public clients cannot use the client credentials grant.");
            }
        }
        else if (string.IsNullOrEmpty(client.ClientSecret) || client.ClientSecret.Length < MinimumSecretLength)
        {
            Error(Fields.ClientSecret, $"Confidential clients need a client secret of at least {MinimumSecretLength} characters.");
        }

        if (grants.Contains(ClientGrantType.RefreshToken) && !usesCode)
        {
            Error(Fields.GrantTypes, "The refresh token grant requires the authorization code grant.");
        }

        if (usesCode && client.RedirectUris.Count == 0)
        {
            Error(Fields.RedirectUris, "The authorization code grant requires at least one redirect URI.");
        }

        if (!usesCode && client.RedirectUris.Count > 0)
        {
            Error(Fields.RedirectUris, "Redirect URIs are only used with the authorization code grant.");
        }

        if (!usesCode && client.PostLogoutRedirectUris.Count > 0)
        {
            Error(Fields.PostLogoutRedirectUris, "Redirect URIs are only used with the authorization code grant.");
        }

        CheckUris(Fields.RedirectUris, client.RedirectUris);
        CheckUris(Fields.PostLogoutRedirectUris, client.PostLogoutRedirectUris);

        foreach (var scope in client.Scopes)
        {
            if (!SupportedScopes.Contains(scope) && apiScopes?.Contains(scope) != true)
            {
                Error(Fields.Scopes, $"Scope '{scope}' is not supported.");
            }
            else if (UserScopes.Contains(scope) && !usesCode)
            {
                Error(Fields.Scopes, $"Scope '{scope}' requires the authorization code grant.");
            }
        }

        if (client.Scopes.Contains(Scopes.OfflineAccess) != grants.Contains(ClientGrantType.RefreshToken))
        {
            Error(Fields.Scopes, "The offline_access scope and the refresh token grant go together.");
        }

        return errors;

        void CheckUris(string field, IEnumerable<string> uris)
        {
            foreach (var uri in uris)
            {
                if (!IsAllowedRedirectUri(uri))
                {
                    Error(field, $"Redirect URI '{uri}' is not allowed. Use an exact HTTPS URL (HTTP only for loopback) or a " +
                                 "private-use scheme such as com.example.app:/callback, without wildcards or fragments.");
                }
            }
        }
    }

    /// <summary>Request field names that rule violations refer to.</summary>
    public static class Fields
    {
        public const string ClientId = "clientId";
        public const string ClientSecret = "clientSecret";
        public const string GrantTypes = "grantTypes";
        public const string RedirectUris = "redirectUris";
        public const string PostLogoutRedirectUris = "postLogoutRedirectUris";
        public const string Scopes = "scopes";
    }

    /// <summary>
    /// Exact, absolute redirect URIs only: HTTPS, HTTP on a loopback address (native apps, RFC 8252), or a private-use
    /// scheme in reverse-domain form for mobile apps. No wildcards, fragments or embedded credentials.
    /// </summary>
    public static bool IsAllowedRedirectUri(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Contains('*') || !Uri.TryCreate(value, UriKind.Absolute, out var uri))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.UserInfo))
        {
            return false;
        }

        return uri.Scheme switch
        {
            "https" => true,
            "http" => uri.IsLoopback,
            _ => uri.Scheme.Contains('.', StringComparison.Ordinal),
        };
    }

    public static OpenIddictApplicationDescriptor ToDescriptor(string clientId, OidcClientDefinition client)
    {
        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientType = client.ClientType == ClientType.Public ? ClientTypes.Public : ClientTypes.Confidential,
            ClientSecret = client.ClientType == ClientType.Confidential ? client.ClientSecret : null,
            ConsentType = client.ConsentType switch
            {
                ClientConsentType.Implicit => ConsentTypes.Implicit,
                ClientConsentType.External => ConsentTypes.External,
                _ => ConsentTypes.Explicit,
            },
            DisplayName = string.IsNullOrWhiteSpace(client.DisplayName) ? clientId : client.DisplayName,
        };

        var grants = client.GrantTypes.ToHashSet();

        descriptor.Permissions.Add(Permissions.Endpoints.Token);
        descriptor.Permissions.Add(Permissions.Endpoints.Revocation);

        if (client.ClientType == ClientType.Confidential)
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Introspection);
        }

        if (grants.Contains(ClientGrantType.AuthorizationCode))
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Authorization);
            descriptor.Permissions.Add(Permissions.Endpoints.EndSession);
            descriptor.Permissions.Add(Permissions.GrantTypes.AuthorizationCode);
            descriptor.Permissions.Add(Permissions.ResponseTypes.Code);
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }

        if (grants.Contains(ClientGrantType.RefreshToken))
        {
            descriptor.Permissions.Add(Permissions.GrantTypes.RefreshToken);
        }

        if (grants.Contains(ClientGrantType.ClientCredentials))
        {
            descriptor.Permissions.Add(Permissions.GrantTypes.ClientCredentials);
        }

        // "openid" needs no permission and "offline_access" is governed by the refresh token grant permission.
        foreach (var scope in client.Scopes.Where(scope => scope is not (Scopes.OpenId or Scopes.OfflineAccess)))
        {
            descriptor.Permissions.Add(Permissions.Prefixes.Scope + scope);
        }

        foreach (var uri in client.RedirectUris)
        {
            descriptor.RedirectUris.Add(new Uri(uri, UriKind.Absolute));
        }

        foreach (var uri in client.PostLogoutRedirectUris)
        {
            descriptor.PostLogoutRedirectUris.Add(new Uri(uri, UriKind.Absolute));
        }

        return descriptor;
    }
}
