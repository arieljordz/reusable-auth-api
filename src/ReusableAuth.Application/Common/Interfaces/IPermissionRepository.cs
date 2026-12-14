using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Entities;

namespace ReusableAuth.Application.Common.Interfaces;

public sealed record PermissionFilter(string? ClientId, bool? Platform, string? Search);

/// <summary>Permissions and their grants to roles and users.</summary>
public interface IPermissionRepository
{
    Task<PagedResult<Permission>> ListAsync(PermissionFilter filter, PageRequest page, CancellationToken cancellationToken);

    Task<Permission?> GetAsync(Guid permissionId, CancellationToken cancellationToken);

    /// <summary>Whether the client (null for the platform) already has a permission with this name, ignoring case.</summary>
    Task<bool> NameExistsAsync(string? clientId, string name, Guid? exceptId, CancellationToken cancellationToken);

    void Add(Permission permission);

    /// <summary>Saves pending changes. A unique-name race surfaces as a conflict error.</summary>
    Task SaveChangesAsync(CancellationToken cancellationToken);

    Task<IReadOnlyList<Permission>> GetRolePermissionsAsync(Guid roleId, CancellationToken cancellationToken);

    /// <summary>Permissions granted to the user directly (not through roles).</summary>
    Task<IReadOnlyList<Permission>> GetUserPermissionsAsync(Guid userId, CancellationToken cancellationToken);

    /// <summary>Returns false when the role already had it.</summary>
    Task<bool> GrantToRoleAsync(Guid roleId, Guid permissionId, CancellationToken cancellationToken);

    /// <summary>Returns false when the role did not have it.</summary>
    Task<bool> RevokeFromRoleAsync(Guid roleId, Guid permissionId, CancellationToken cancellationToken);

    Task<bool> GrantToUserAsync(Guid userId, Guid permissionId, CancellationToken cancellationToken);

    Task<bool> RevokeFromUserAsync(Guid userId, Guid permissionId, CancellationToken cancellationToken);
}

/// <summary>Registered OpenID Connect client applications.</summary>
public interface IClientDirectory
{
    Task<bool> ExistsAsync(string clientId, CancellationToken cancellationToken);

    /// <summary>
    /// Origins (scheme://host[:port]) of the redirect URIs of active public clients: the browser apps that call the
    /// token, userinfo and revocation endpoints from their own origin. Cached briefly.
    /// </summary>
    Task<IReadOnlySet<string>> GetBrowserOriginsAsync(CancellationToken cancellationToken);
}
