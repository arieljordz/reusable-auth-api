using ReusableAuth.Domain.Constants;

namespace ReusableAuth.Infrastructure.Persistence.Seed;

/// <summary>
/// Platform permissions and the Admin role's grants, seeded through the model (HasData) so migrations create them in
/// every environment. Ids are fixed; adding a constant to <see cref="PlatformPermissions"/> needs an entry here and a
/// migration. SuperAdmin gets no rows: it holds every platform permission implicitly.
/// </summary>
internal static class PlatformPermissionSeed
{
    private static readonly DateTimeOffset SeededAtUtc = new(2026, 12, 14, 0, 0, 0, TimeSpan.Zero);

    private static readonly (string Id, string Name, string Description)[] Definitions =
    [
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0001", PlatformPermissions.UsersView, "View user accounts, their roles and permissions."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0002", PlatformPermissions.RolesView, "View roles and their members."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0003", PlatformPermissions.RolesCreate, "Create roles."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0004", PlatformPermissions.RolesUpdate, "Rename roles and change their descriptions."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0005", PlatformPermissions.RolesDelete, "Delete roles that have no members."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0006", PlatformPermissions.RolesAssign, "Add users to roles and remove them."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0007", PlatformPermissions.PermissionsView, "View permissions."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0008", PlatformPermissions.PermissionsCreate, "Create permissions of client applications."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0009", PlatformPermissions.PermissionsUpdate, "Rename application permissions and change their descriptions."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000a", PlatformPermissions.PermissionsAssign, "Grant permissions to roles and users, and revoke them."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000b", PlatformPermissions.ClientsView, "View client applications and their configuration."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000c", PlatformPermissions.ClientsCreate, "Register client applications."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000d", PlatformPermissions.ClientsUpdate, "Change client applications, their status and secrets."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000e", PlatformPermissions.ClientsDelete, "Delete client applications with their tokens and permissions."),
        ("6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a000f", PlatformPermissions.AuditLogsView, "Read the audit trail of security events."),
    ];

    /// <summary>Anonymous objects, because the entity only has private setters.</summary>
    public static object[] Permissions { get; } =
    [
        .. Definitions.Select(d => new
        {
            Id = Guid.Parse(d.Id),
            d.Name,
            d.Description,
            ClientId = (string?)null,
            CreatedAtUtc = SeededAtUtc,
            UpdatedAtUtc = (DateTimeOffset?)null,
        }),
    ];

    public static object[] AdminGrants { get; } =
    [
        .. Definitions.Select(d => new { RoleId = SystemRoleSeed.AdminRoleId, PermissionId = Guid.Parse(d.Id) }),
    ];

    public static Guid IdOf(string permission) =>
        Guid.Parse(Definitions.Single(d => d.Name == permission).Id);
}
