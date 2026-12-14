using ReusableAuth.Domain.Constants;

namespace ReusableAuth.Application.Common.Interfaces;

/// <summary>
/// What a user may do on the platform: their roles, and the platform permissions they hold through those roles or
/// directly. Accounts that are not active and verified hold no permissions, whatever their roles.
/// </summary>
public sealed record UserAuthority(bool IsActive, IReadOnlySet<string> Roles, IReadOnlySet<string> Permissions)
{
    public static UserAuthority None { get; } =
        new(false, new HashSet<string>(StringComparer.Ordinal), new HashSet<string>(StringComparer.Ordinal));

    /// <summary>An active SuperAdmin, who holds every platform permission.</summary>
    public bool IsSuperAdmin => IsActive && Roles.Contains(SystemRoles.SuperAdmin);

    /// <summary>Has the SuperAdmin or Admin role, active or not. Such accounts can only be changed by a SuperAdmin.</summary>
    public bool HasAdministrativeRole => SystemRoles.Administrative.Any(Roles.Contains);

    public bool Has(string permission) => Permissions.Contains(permission);
}

/// <summary>
/// Reads permissions from the database, so changes apply to the next request, whatever tokens or cookies the user
/// holds. Results are cached for the current request only.
/// </summary>
public interface IPermissionService
{
    Task<UserAuthority> GetAuthorityAsync(Guid userId, CancellationToken cancellationToken);

    /// <summary>Names of the permissions of one client application that the user holds (through roles or directly).</summary>
    Task<IReadOnlyList<string>> GetClientPermissionsAsync(Guid userId, string clientId, CancellationToken cancellationToken);
}
