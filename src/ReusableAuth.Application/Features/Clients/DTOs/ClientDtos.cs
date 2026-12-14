using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Clients.DTOs;

public sealed record ClientDto(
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
/// A newly registered client. <see cref="ClientSecret"/> is set for confidential clients only, and this is the only
/// response that contains it: the server keeps just a hash.
/// </summary>
public sealed record RegisteredClientDto(ClientDto Client, string? ClientSecret);

/// <summary>A newly generated client secret, returned once.</summary>
public sealed record ClientSecretDto(string ClientId, string ClientSecret);
