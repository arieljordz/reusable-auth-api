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
    IRequestContext requestContext,
    IAuditLog auditLog)
{
    private Task<UserAuthority> CallerAsync(CancellationToken cancellationToken) =>
        permissionService.GetAuthorityAsync(requestContext.RequireUserId(), cancellationToken);

    /// <summary>Renaming a role or changing its description: administrative roles need SuperAdmin.</summary>
    public async Task EnsureCanManageRoleAsync(RoleInfo role, CancellationToken cancellationToken)
    {
        var caller = await CallerAsync(cancellationToken);
        await EnsureAsync(AdministrationRules.CanManageRole(caller, role.Name), AuditTargets.Role, role.Id, userId: null, cancellationToken);
    }

    /// <summary>Adding a user to a role, or removing them, hands over or takes away everything the role grants.</summary>
    public async Task EnsureCanChangeMembershipAsync(RoleInfo role, Guid userId, CancellationToken cancellationToken)
    {
        var caller = await CallerAsync(cancellationToken);
        var target = await permissionService.GetAuthorityAsync(userId, cancellationToken);
        var rolePermissions = await permissions.GetRolePermissionsAsync(role.Id, cancellationToken);

        await EnsureAsync(
            AdministrationRules.CanManageRole(caller, role.Name)
                ?? AdministrationRules.CanManageUser(caller, target)
                ?? AdministrationRules.CanGrant(caller, PlatformNames(rolePermissions)),
            AuditTargets.Role, role.Id, userId, cancellationToken);
    }

    public async Task EnsureCanChangeRolePermissionAsync(RoleInfo role, Permission permission, CancellationToken cancellationToken)
    {
        var caller = await CallerAsync(cancellationToken);
        await EnsureAsync(
            AdministrationRules.CanManageRole(caller, role.Name) ?? AdministrationRules.CanGrant(caller, PlatformNames([permission])),
            AuditTargets.Role, role.Id, userId: null, cancellationToken);
    }

    public async Task EnsureCanChangeUserPermissionAsync(Guid userId, Permission permission, CancellationToken cancellationToken)
    {
        var caller = await CallerAsync(cancellationToken);
        var target = await permissionService.GetAuthorityAsync(userId, cancellationToken);
        await EnsureAsync(
            AdministrationRules.CanManageUser(caller, target) ?? AdministrationRules.CanGrant(caller, PlatformNames([permission])),
            AuditTargets.Permission, permission.Id, userId, cancellationToken);
    }

    private static IEnumerable<string> PlatformNames(IEnumerable<Permission> permissions) =>
        permissions.Where(p => p.IsPlatform).Select(p => p.Name);

    /// <summary>Refusals are audited: a caller probing past their own authority is worth an alert.</summary>
    private async Task EnsureAsync(string? failure, string targetType, Guid targetId, Guid? userId, CancellationToken cancellationToken)
    {
        if (failure is null)
        {
            return;
        }

        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.EscalationDenied, Succeeded: false)
            {
                UserId = userId,
                TargetType = targetType,
                TargetId = targetId.ToString(),
                Details = new Dictionary<string, string?> { ["reason"] = failure },
            },
            cancellationToken);

        throw new ForbiddenAccessException(failure);
    }
}
