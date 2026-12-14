using System.Collections.Frozen;

namespace ReusableAuth.Domain.Constants;

/// <summary>
/// Permissions that guard ReusableAuth's own management API. They are defined here, seeded by migration and cannot be
/// created, renamed or deleted at runtime. The constants double as authorization policy names:
/// <c>[Authorize(Policy = PlatformPermissions.UsersView)]</c>.
/// Permissions of client applications (for example "Products.View" of an e-commerce app) are data, not constants.
/// </summary>
public static class PlatformPermissions
{
    public const string UsersView = "Users.View";

    public const string RolesView = "Roles.View";
    public const string RolesCreate = "Roles.Create";
    public const string RolesUpdate = "Roles.Update";
    public const string RolesDelete = "Roles.Delete";

    /// <summary>Add users to roles and remove them.</summary>
    public const string RolesAssign = "Roles.Assign";

    public const string PermissionsView = "Permissions.View";
    public const string PermissionsCreate = "Permissions.Create";
    public const string PermissionsUpdate = "Permissions.Update";

    /// <summary>Grant permissions to roles and users, and revoke them.</summary>
    public const string PermissionsAssign = "Permissions.Assign";

    /// <summary>View client applications and their configuration (never their secrets).</summary>
    public const string ClientsView = "Clients.View";

    /// <summary>Register client applications. An administrator power: a client decides where users are sent after sign-in.</summary>
    public const string ClientsCreate = "Clients.Create";

    /// <summary>Change client configuration and status, and rotate client secrets.</summary>
    public const string ClientsUpdate = "Clients.Update";

    public const string ClientsDelete = "Clients.Delete";

    /// <summary>Read the audit trail. It contains IP addresses and user agents: personal data.</summary>
    public const string AuditLogsView = "AuditLogs.View";

    public static IReadOnlyList<string> All { get; } =
    [
        UsersView,
        RolesView, RolesCreate, RolesUpdate, RolesDelete, RolesAssign,
        PermissionsView, PermissionsCreate, PermissionsUpdate, PermissionsAssign,
        ClientsView, ClientsCreate, ClientsUpdate, ClientsDelete,
        AuditLogsView,
    ];

    private static readonly FrozenSet<string> Defined = All.ToFrozenSet(StringComparer.Ordinal);

    public static bool IsDefined(string permission) => Defined.Contains(permission);
}
