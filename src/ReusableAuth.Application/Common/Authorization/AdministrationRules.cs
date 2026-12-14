using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Entities;

namespace ReusableAuth.Application.Common.Authorization;

/// <summary>
/// Rules that stop administrators from granting more than they have. The endpoint permission (for example
/// Roles.Assign) says who may use an operation; these rules say on what. Each returns null when allowed, or the reason.
/// </summary>
public static class AdministrationRules
{
    public const string AdministrativeRoleMessage = "Only a SuperAdmin can change the SuperAdmin and Admin roles.";
    public const string AdministratorMessage = "Only a SuperAdmin can change the roles or permissions of an administrator.";
    public const string UnheldPermissionMessage = "You can only grant or revoke platform permissions you hold yourself.";

    /// <summary>Membership and permissions of the SuperAdmin and Admin roles.</summary>
    public static string? CanManageRole(UserAuthority caller, string roleName) =>
        SystemRoles.Administrative.Contains(roleName) && !caller.IsSuperAdmin ? AdministrativeRoleMessage : null;

    /// <summary>Roles and direct permissions of another account.</summary>
    public static string? CanManageUser(UserAuthority caller, UserAuthority target) =>
        target.HasAdministrativeRole && !caller.IsSuperAdmin ? AdministratorMessage : null;

    /// <summary>Granting or revoking platform permissions, directly or through a role's membership.</summary>
    public static string? CanGrant(UserAuthority caller, IEnumerable<string> platformPermissions) =>
        platformPermissions.All(caller.Has) ? null : UnheldPermissionMessage;
}

/// <summary>Applies <see cref="AdministrationRules"/> for the current caller and throws 403 when one fails.</summary>
public sealed class AdministrationGuard(
    IPermissionService permissionService,
    IPermissionRepository permissions,
    IRequestContext requestContext)
{
    public Task<UserAuthority> CallerAsync(CancellationToken cancellationToken) =>
        permissionService.GetAuthorityAsync(requestContext.RequireUserId(), cancellationToken);

    /// <summary>Adding a user to a role, or removing them, hands over or takes away everything the role grants.</summary>
    public async Task EnsureCanChangeMembershipAsync(RoleInfo role, Guid userId, CancellationToken cancellationToken)
    {
        var caller = await CallerAsync(cancellationToken);
        var target = await permissionService.GetAuthorityAsync(userId, cancellationToken);
        var rolePermissions = await permissions.GetRolePermissionsAsync(role.Id, cancellationToken);

        Ensure(AdministrationRules.CanManageRole(caller, role.Name)
               ?? AdministrationRules.CanManageUser(caller, target)
               ?? AdministrationRules.CanGrant(caller, PlatformNames(rolePermissions)));
    }

    public async Task EnsureCanChangeRolePermissionAsync(RoleInfo role, Permission permission, CancellationToken cancellationToken)
    {
        var caller = await CallerAsync(cancellationToken);
        Ensure(AdministrationRules.CanManageRole(caller, role.Name)
               ?? AdministrationRules.CanGrant(caller, PlatformNames([permission])));
    }

    public async Task EnsureCanChangeUserPermissionAsync(Guid userId, Permission permission, CancellationToken cancellationToken)
    {
        var caller = await CallerAsync(cancellationToken);
        var target = await permissionService.GetAuthorityAsync(userId, cancellationToken);
        Ensure(AdministrationRules.CanManageUser(caller, target)
               ?? AdministrationRules.CanGrant(caller, PlatformNames([permission])));
    }

    private static IEnumerable<string> PlatformNames(IEnumerable<Permission> permissions) =>
        permissions.Where(p => p.IsPlatform).Select(p => p.Name);

    private static void Ensure(string? failure)
    {
        if (failure is not null)
        {
            throw new ForbiddenAccessException(failure);
        }
    }
}
