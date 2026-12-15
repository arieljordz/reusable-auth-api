using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.Application.Common.Interfaces;

/// <summary>Read model of a role.</summary>
public sealed record RoleInfo(
    Guid Id,
    string Name,
    string? Description,
    bool IsSystemRole,
    int UserCount,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? UpdatedAtUtc);

public enum RoleMembershipChange
{
    Done,

    /// <summary>Adding: the user already had the role. Removing: the user did not have it.</summary>
    NothingToDo,

    /// <summary>Removing the user would leave the role without members, which was not allowed.</summary>
    LastMember,
}

/// <summary>Roles and role membership, backed by ASP.NET Core Identity.</summary>
public interface IRoleService
{
    /// <summary>Identity error code returned when the role name is taken (compared case-insensitively).</summary>
    public const string DuplicateRoleNameCode = "DuplicateRoleName";

    Task<PagedResult<RoleInfo>> ListAsync(string? search, PageRequest page, CancellationToken cancellationToken);

    Task<RoleInfo?> FindAsync(Guid roleId, CancellationToken cancellationToken);

    Task<(IdentityOperationResult Result, Guid RoleId)> CreateAsync(
        string name,
        string? description,
        CancellationToken cancellationToken);

    Task<IdentityOperationResult> UpdateAsync(
        Guid roleId,
        string name,
        string? description,
        CancellationToken cancellationToken);

    /// <summary>Deletes the role only if it has no members at that moment. Returns false otherwise.</summary>
    Task<bool> DeleteIfUnusedAsync(Guid roleId, CancellationToken cancellationToken);

    Task<PagedResult<UserAccount>> ListMembersAsync(Guid roleId, PageRequest page, CancellationToken cancellationToken);

    Task<RoleMembershipChange> AddMemberAsync(Guid roleId, Guid userId, CancellationToken cancellationToken);

    /// <summary>Removes a user from a role. With <c>keepLastMember</c>, refuses (atomically) to remove the role's last member.</summary>
    Task<RoleMembershipChange> RemoveMemberAsync(
        Guid roleId,
        Guid userId,
        bool keepLastMember,
        CancellationToken cancellationToken);
}
