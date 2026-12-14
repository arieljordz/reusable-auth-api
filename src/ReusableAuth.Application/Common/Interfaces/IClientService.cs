using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Common.Interfaces;

/// <summary>What an administrator can change on a client. The client id and client type are fixed at creation.</summary>
public sealed record ClientSettings(
    string? DisplayName,
    ClientConsentType ConsentType,
    IReadOnlyList<ClientGrantType> GrantTypes,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> Scopes);

/// <summary>A registered client application, as the authorization server enforces it. Never includes the secret.</summary>
public sealed record ClientInfo(
    string ClientId,
    string DisplayName,
    ClientType ClientType,
    ClientConsentType ConsentType,
    ClientStatus Status,
    ClientManagedBy ManagedBy,
    IReadOnlyList<ClientGrantType> GrantTypes,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> Scopes,
    DateTimeOffset? CreatedAtUtc,
    DateTimeOffset? UpdatedAtUtc);

/// <summary>
/// Client applications of the authorization server (OpenIddict). Methods that change a client throw
/// <see cref="Exceptions.NotFoundException"/> when it does not exist.
/// </summary>
public interface IClientService
{
    /// <summary>Problems with a registration against the authorization server's client rules, by request field.</summary>
    IReadOnlyList<ApiError> Validate(string clientId, ClientType clientType, ClientSettings settings);

    /// <summary>Clients ordered by client id; <paramref name="search"/> matches the start of the client id or display name.</summary>
    Task<PagedResult<ClientInfo>> ListAsync(string? search, PageRequest page, CancellationToken cancellationToken);

    Task<ClientInfo?> FindAsync(string clientId, CancellationToken cancellationToken);

    /// <summary>
    /// Registers a client managed by the API. Returns null when the client id is taken; otherwise the generated secret
    /// for a confidential client (stored hashed, so this is the only time it is available) or an empty string.
    /// </summary>
    Task<string?> CreateAsync(string clientId, ClientType clientType, ClientSettings settings, CancellationToken cancellationToken);

    /// <summary>
    /// Replaces the client's settings. When the change takes away anything the client could do before (a grant type,
    /// scope or endpoint), its tokens and authorizations are revoked and the result is true.
    /// </summary>
    Task<bool> UpdateAsync(string clientId, ClientSettings settings, CancellationToken cancellationToken);

    /// <summary>Enables or disables the client. Disabling revokes all its tokens and authorizations.</summary>
    Task SetStatusAsync(string clientId, ClientStatus status, CancellationToken cancellationToken);

    /// <summary>Replaces the secret of a confidential client and returns the new one; the old one stops working at once.</summary>
    Task<string> RotateSecretAsync(string clientId, CancellationToken cancellationToken);

    /// <summary>Deletes the client with its tokens, authorizations and application permissions, in one transaction.</summary>
    Task DeleteAsync(string clientId, CancellationToken cancellationToken);
}
