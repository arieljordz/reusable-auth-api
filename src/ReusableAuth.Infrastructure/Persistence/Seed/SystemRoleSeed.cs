using ReusableAuth.Domain.Constants;
using ReusableAuth.Infrastructure.Identity;

namespace ReusableAuth.Infrastructure.Persistence.Seed;

/// <summary>
/// System roles seeded through the EF Core model (HasData), so they are created by migrations in every environment.
/// Ids, stamps and timestamps are fixed: changing them generates a data migration.
/// </summary>
internal static class SystemRoleSeed
{
    private static readonly DateTimeOffset SeededAtUtc = new(2026, 12, 13, 0, 0, 0, TimeSpan.Zero);

    public static readonly Guid SuperAdminRoleId = Guid.Parse("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0001");
    public static readonly Guid AdminRoleId = Guid.Parse("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002");

    public static IReadOnlyList<ApplicationRole> Roles { get; } =
    [
        Create("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0001", SystemRoles.SuperAdmin,
            "Full control of the platform, including other administrators."),
        Create("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002", SystemRoles.Admin,
            "Manages users, roles, permissions and client applications."),
        Create("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0003", SystemRoles.Manager,
            "Elevated access granted per application through permissions."),
        Create("0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0004", SystemRoles.User,
            "Default role for registered users."),
    ];

    private static ApplicationRole Create(string id, string name, string description) => new()
    {
        Id = Guid.Parse(id),
        Name = name,
        NormalizedName = name.ToUpperInvariant(),
        ConcurrencyStamp = $"{id}-seed",
        Description = description,
        IsSystemRole = true,
        CreatedAtUtc = SeededAtUtc,
    };
}
