using System.Globalization;
using System.Text.Json;
using OpenIddict.Abstractions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Enums;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>
/// ReusableAuth's own client metadata, kept in the OpenIddict application's Properties column so OpenIddict stays the
/// single registry of clients: status, who manages the registration, and when it was created and last changed (UTC).
/// </summary>
internal static class ClientProperties
{
    public const string Status = "reusableauth:status";
    public const string ManagedBy = "reusableauth:managed_by";
    public const string CreatedAt = "reusableauth:created_at";
    public const string UpdatedAt = "reusableauth:updated_at";

    public static ClientStatus GetStatus(IReadOnlyDictionary<string, JsonElement> properties) =>
        ReadEnum(properties, Status, ClientStatus.Active);

    public static ClientManagedBy GetManagedBy(IReadOnlyDictionary<string, JsonElement> properties) =>
        ReadEnum(properties, ManagedBy, ClientManagedBy.Api);

    public static DateTimeOffset? GetTimestamp(IReadOnlyDictionary<string, JsonElement> properties, string key) =>
        properties.TryGetValue(key, out var value) && value.ValueKind == JsonValueKind.String
        && DateTimeOffset.TryParse(value.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var timestamp)
            ? timestamp
            : null;

    public static void SetStatus(OpenIddictApplicationDescriptor descriptor, ClientStatus status) =>
        descriptor.Properties[Status] = JsonSerializer.SerializeToElement(status.ToString());

    public static void SetManagedBy(OpenIddictApplicationDescriptor descriptor, ClientManagedBy managedBy) =>
        descriptor.Properties[ManagedBy] = JsonSerializer.SerializeToElement(managedBy.ToString());

    public static void SetTimestamp(OpenIddictApplicationDescriptor descriptor, string key, DateTimeOffset value) =>
        descriptor.Properties[key] = JsonSerializer.SerializeToElement(value.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));

    /// <summary>The client's metadata, settings and status as the API shows them. Never includes the secret.</summary>
    public static ClientInfo ToClientInfo(OpenIddictApplicationDescriptor descriptor)
    {
        var permissions = descriptor.Permissions;
        var grants = new List<ClientGrantType>();
        if (permissions.Contains(Permissions.GrantTypes.AuthorizationCode))
        {
            grants.Add(ClientGrantType.AuthorizationCode);
        }

        if (permissions.Contains(Permissions.GrantTypes.RefreshToken))
        {
            grants.Add(ClientGrantType.RefreshToken);
        }

        if (permissions.Contains(Permissions.GrantTypes.ClientCredentials))
        {
            grants.Add(ClientGrantType.ClientCredentials);
        }

        // "openid" and "offline_access" have no scope permission (OidcClientRules.ToDescriptor): code flow clients may
        // always ask for "openid", and "offline_access" follows the refresh token grant.
        var scopes = new List<string>();
        if (grants.Contains(ClientGrantType.AuthorizationCode))
        {
            scopes.Add(Scopes.OpenId);
        }

        scopes.AddRange(permissions
            .Where(permission => permission.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal))
            .Select(permission => permission[Permissions.Prefixes.Scope.Length..]));

        if (grants.Contains(ClientGrantType.RefreshToken))
        {
            scopes.Add(Scopes.OfflineAccess);
        }

        var clientId = descriptor.ClientId!;
        return new ClientInfo(
            clientId,
            string.IsNullOrWhiteSpace(descriptor.DisplayName) ? clientId : descriptor.DisplayName,
            descriptor.ClientType == ClientTypes.Public ? ClientType.Public : ClientType.Confidential,
            descriptor.ConsentType switch
            {
                ConsentTypes.Implicit => ClientConsentType.Implicit,
                ConsentTypes.External => ClientConsentType.External,
                _ => ClientConsentType.Explicit,
            },
            GetStatus(descriptor.Properties),
            GetManagedBy(descriptor.Properties),
            grants,
            [.. descriptor.RedirectUris.Select(uri => uri.OriginalString)],
            [.. descriptor.PostLogoutRedirectUris.Select(uri => uri.OriginalString)],
            scopes,
            GetTimestamp(descriptor.Properties, CreatedAt),
            GetTimestamp(descriptor.Properties, UpdatedAt));
    }

    private static TEnum ReadEnum<TEnum>(IReadOnlyDictionary<string, JsonElement> properties, string key, TEnum fallback)
        where TEnum : struct, Enum =>
        properties.TryGetValue(key, out var value) && value.ValueKind == JsonValueKind.String
        && Enum.TryParse<TEnum>(value.GetString(), ignoreCase: false, out var parsed)
            ? parsed
            : fallback;
}
