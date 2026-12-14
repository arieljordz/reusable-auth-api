using System.Collections.Frozen;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>Fails startup with every problem in the configured clients.</summary>
internal sealed class OidcClientRegistrationValidator : IValidateOptions<OidcClientRegistrationOptions>
{
    public ValidateOptionsResult Validate(string? name, OidcClientRegistrationOptions options)
    {
        var errors = options.Clients.SelectMany(client => OidcClientRules.Validate(client.Key, client.Value)).ToList();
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

    public static IReadOnlyList<string> Validate(string clientId, OidcClientDefinition client)
    {
        var errors = new List<string>();
        void Error(string message) => errors.Add($"Client '{clientId}': {message}");

        if (!ClientIdPattern().IsMatch(clientId))
        {
            Error("the client id must be 3-100 lowercase letters, digits, '.', '_' or '-'.");
        }

        var grants = client.GrantTypes.ToHashSet();
        var usesCode = grants.Contains(OidcGrantType.AuthorizationCode);

        if (grants.Count == 0)
        {
            Error("at least one grant type is required.");
        }

        if (client.ClientType == OidcClientType.Public)
        {
            if (!string.IsNullOrEmpty(client.ClientSecret))
            {
                Error("public clients must not have a client secret.");
            }

            if (grants.Contains(OidcGrantType.ClientCredentials))
            {
                Error("public clients cannot use the client credentials grant.");
            }
        }
        else if (string.IsNullOrEmpty(client.ClientSecret) || client.ClientSecret.Length < MinimumSecretLength)
        {
            Error($"confidential clients need a client secret of at least {MinimumSecretLength} characters.");
        }

        if (grants.Contains(OidcGrantType.RefreshToken) && !usesCode)
        {
            Error("the refresh token grant requires the authorization code grant.");
        }

        if (usesCode && client.RedirectUris.Count == 0)
        {
            Error("the authorization code grant requires at least one redirect URI.");
        }

        if (!usesCode && (client.RedirectUris.Count > 0 || client.PostLogoutRedirectUris.Count > 0))
        {
            Error("redirect URIs are only used with the authorization code grant.");
        }

        foreach (var uri in client.RedirectUris.Concat(client.PostLogoutRedirectUris))
        {
            if (!IsAllowedRedirectUri(uri))
            {
                Error($"redirect URI '{uri}' is not allowed. Use an exact HTTPS URL (HTTP only for loopback) or a " +
                      "private-use scheme such as com.example.app:/callback, without wildcards or fragments.");
            }
        }

        foreach (var scope in client.Scopes)
        {
            if (!SupportedScopes.Contains(scope))
            {
                Error($"scope '{scope}' is not supported.");
            }
            else if (UserScopes.Contains(scope) && !usesCode)
            {
                Error($"scope '{scope}' requires the authorization code grant.");
            }
        }

        if (client.Scopes.Contains(Scopes.OfflineAccess) != grants.Contains(OidcGrantType.RefreshToken))
        {
            Error("the offline_access scope and the refresh token grant go together.");
        }

        return errors;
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
            ClientType = client.ClientType == OidcClientType.Public ? ClientTypes.Public : ClientTypes.Confidential,
            ClientSecret = client.ClientType == OidcClientType.Confidential ? client.ClientSecret : null,
            ConsentType = client.ConsentType switch
            {
                OidcConsentType.Implicit => ConsentTypes.Implicit,
                OidcConsentType.External => ConsentTypes.External,
                _ => ConsentTypes.Explicit,
            },
            DisplayName = string.IsNullOrWhiteSpace(client.DisplayName) ? clientId : client.DisplayName,
        };

        var grants = client.GrantTypes.ToHashSet();

        descriptor.Permissions.Add(Permissions.Endpoints.Token);
        descriptor.Permissions.Add(Permissions.Endpoints.Revocation);

        if (client.ClientType == OidcClientType.Confidential)
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Introspection);
        }

        if (grants.Contains(OidcGrantType.AuthorizationCode))
        {
            descriptor.Permissions.Add(Permissions.Endpoints.Authorization);
            descriptor.Permissions.Add(Permissions.Endpoints.EndSession);
            descriptor.Permissions.Add(Permissions.GrantTypes.AuthorizationCode);
            descriptor.Permissions.Add(Permissions.ResponseTypes.Code);
            descriptor.Requirements.Add(Requirements.Features.ProofKeyForCodeExchange);
        }

        if (grants.Contains(OidcGrantType.RefreshToken))
        {
            descriptor.Permissions.Add(Permissions.GrantTypes.RefreshToken);
        }

        if (grants.Contains(OidcGrantType.ClientCredentials))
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
