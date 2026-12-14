using System.Data;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Identity;

internal sealed class RoleService(
    RoleManager<ApplicationRole> roleManager,
    UserManager<ApplicationUser> userManager,
    ApplicationDbContext dbContext) : IRoleService
{
    public async Task<PagedResult<RoleInfo>> ListAsync(string? search, PageRequest page, CancellationToken cancellationToken)
    {
        var query = dbContext.Roles.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var normalized = roleManager.NormalizeKey(search.Trim()) ?? string.Empty;
            query = query.Where(r => r.NormalizedName!.StartsWith(normalized));
        }

        var total = await query.CountAsync(cancellationToken);
        var items = await Project(query.OrderBy(r => r.Name).Skip(page.Skip).Take(page.PageSize))
            .ToListAsync(cancellationToken);

        return new PagedResult<RoleInfo>(items, page.Page, page.PageSize, total);
    }

    public Task<RoleInfo?> FindAsync(Guid roleId, CancellationToken cancellationToken) =>
        Project(dbContext.Roles.AsNoTracking().Where(r => r.Id == roleId)).FirstOrDefaultAsync(cancellationToken);

    public async Task<(IdentityOperationResult Result, Guid RoleId)> CreateAsync(
        string name,
        string? description,
        CancellationToken cancellationToken)
    {
        var role = new ApplicationRole(name) { Description = Clean(description) };
        var result = await roleManager.CreateAsync(role);
        return (IdentityService.Map(result), result.Succeeded ? role.Id : Guid.Empty);
    }

    public async Task<IdentityOperationResult> UpdateAsync(
        Guid roleId,
        string name,
        string? description,
        CancellationToken cancellationToken)
    {
        var role = await roleManager.FindByIdAsync(roleId.ToString())
            ?? throw new InvalidOperationException($"Role {roleId} does not exist.");

        role.Name = name;
        role.Description = Clean(description);
        return IdentityService.Map(await roleManager.UpdateAsync(role));
    }

    // One statement: the role is deleted only if it has no members at that moment. Grants and role claims cascade.
    public async Task<bool> DeleteIfUnusedAsync(Guid roleId, CancellationToken cancellationToken) =>
        await dbContext.Roles
            .Where(r => r.Id == roleId && !r.IsSystemRole && !dbContext.UserRoles.Any(ur => ur.RoleId == roleId))
            .ExecuteDeleteAsync(cancellationToken) > 0;

    public async Task<PagedResult<UserAccount>> ListMembersAsync(Guid roleId, PageRequest page, CancellationToken cancellationToken)
    {
        var query = dbContext.Users.AsNoTracking()
            .Where(u => dbContext.UserRoles.Any(ur => ur.RoleId == roleId && ur.UserId == u.Id));

        var total = await query.CountAsync(cancellationToken);
        var users = await query.OrderBy(u => u.NormalizedEmail).Skip(page.Skip).Take(page.PageSize)
            .ToListAsync(cancellationToken);

        return new PagedResult<UserAccount>([.. users.Select(IdentityService.ToAccount)], page.Page, page.PageSize, total);
    }

    public async Task<RoleMembershipChange> AddMemberAsync(Guid roleId, Guid userId, CancellationToken cancellationToken)
    {
        var (role, user) = await LoadAsync(roleId, userId);
        if (await userManager.IsInRoleAsync(user, role.Name!))
        {
            return RoleMembershipChange.NothingToDo;
        }

        var result = await userManager.AddToRoleAsync(user, role.Name!);
        return result.Succeeded
            ? RoleMembershipChange.Done
            : result.Errors.Any(e => e.Code == nameof(IdentityErrorDescriber.UserAlreadyInRole))
                ? RoleMembershipChange.NothingToDo
                : throw new InvalidOperationException($"Adding the user to the role failed: {string.Join(", ", result.Errors.Select(e => e.Code))}");
    }

    public async Task<RoleMembershipChange> RemoveMemberAsync(
        Guid roleId,
        Guid userId,
        bool keepLastMember,
        CancellationToken cancellationToken)
    {
        // Serializable: two administrators removing each other at the same time cannot both succeed and leave the
        // role empty; one of them waits (or is chosen as deadlock victim and retried) and then sees the other's change.
        var strategy = dbContext.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            await using var transaction = await dbContext.Database.BeginTransactionAsync(IsolationLevel.Serializable, cancellationToken);

            var removed = await dbContext.UserRoles
                .Where(ur => ur.RoleId == roleId && ur.UserId == userId)
                .ExecuteDeleteAsync(cancellationToken);
            if (removed == 0)
            {
                return RoleMembershipChange.NothingToDo;
            }

            if (keepLastMember && !await dbContext.UserRoles.AnyAsync(ur => ur.RoleId == roleId, cancellationToken))
            {
                await transaction.RollbackAsync(cancellationToken);
                return RoleMembershipChange.LastMember;
            }

            await transaction.CommitAsync(cancellationToken);
            return RoleMembershipChange.Done;
        });
    }

    private async Task<(ApplicationRole Role, ApplicationUser User)> LoadAsync(Guid roleId, Guid userId)
    {
        var role = await roleManager.FindByIdAsync(roleId.ToString())
            ?? throw new InvalidOperationException($"Role {roleId} does not exist.");
        var user = await userManager.FindByIdAsync(userId.ToString())
            ?? throw new InvalidOperationException($"User {userId} does not exist.");
        return (role, user);
    }

    private IQueryable<RoleInfo> Project(IQueryable<ApplicationRole> roles) =>
        roles.Select(r => new RoleInfo(
            r.Id,
            r.Name!,
            r.Description,
            r.IsSystemRole,
            dbContext.UserRoles.Count(ur => ur.RoleId == r.Id),
            r.CreatedAtUtc,
            r.UpdatedAtUtc));

    private static string? Clean(string? description) =>
        string.IsNullOrWhiteSpace(description) ? null : description.Trim();
}
