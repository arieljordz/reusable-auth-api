using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Permissions;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Repositories;

internal sealed class PermissionRepository(ApplicationDbContext dbContext) : IPermissionRepository
{
    public async Task<PagedResult<Permission>> ListAsync(
        PermissionFilter filter,
        PageRequest page,
        CancellationToken cancellationToken)
    {
        var query = dbContext.Permissions.AsNoTracking();

        if (filter.ClientId is not null)
        {
            query = query.Where(p => p.ClientId == filter.ClientId);
        }

        query = filter.Platform switch
        {
            true => query.Where(p => p.ClientId == null),
            false => query.Where(p => p.ClientId != null),
            null => query,
        };

        if (!string.IsNullOrWhiteSpace(filter.Search))
        {
            var search = filter.Search.Trim();
            query = query.Where(p => p.Name.StartsWith(search));
        }

        var total = await query.CountAsync(cancellationToken);
        var items = await query
            .OrderBy(p => p.ClientId).ThenBy(p => p.Name)
            .Skip(page.Skip).Take(page.PageSize)
            .ToListAsync(cancellationToken);

        return new PagedResult<Permission>(items, page.Page, page.PageSize, total);
    }

    public Task<Permission?> GetAsync(Guid permissionId, CancellationToken cancellationToken) =>
        dbContext.Permissions.FirstOrDefaultAsync(p => p.Id == permissionId, cancellationToken);

    // The column uses the database's case-insensitive collation, so "products.view" matches "Products.View".
    public Task<bool> NameExistsAsync(string? clientId, string name, Guid? exceptId, CancellationToken cancellationToken) =>
        dbContext.Permissions.AnyAsync(
            p => p.ClientId == clientId && p.Name == name && (exceptId == null || p.Id != exceptId),
            cancellationToken);

    public void Add(Permission permission) => dbContext.Permissions.Add(permission);

    public async Task SaveChangesAsync(CancellationToken cancellationToken)
    {
        try
        {
            await dbContext.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateException exception) when (IsUniqueViolation(exception))
        {
            throw new ConflictException(PermissionMessages.DuplicatePermission);
        }
    }

    public async Task<IReadOnlyList<Permission>> GetRolePermissionsAsync(Guid roleId, CancellationToken cancellationToken) =>
        await dbContext.Permissions.AsNoTracking()
            .Where(p => dbContext.RolePermissions.Any(rp => rp.RoleId == roleId && rp.PermissionId == p.Id))
            .OrderBy(p => p.ClientId).ThenBy(p => p.Name)
            .ToListAsync(cancellationToken);

    public async Task<IReadOnlyList<Permission>> GetUserPermissionsAsync(Guid userId, CancellationToken cancellationToken) =>
        await dbContext.Permissions.AsNoTracking()
            .Where(p => dbContext.UserPermissions.Any(up => up.UserId == userId && up.PermissionId == p.Id))
            .OrderBy(p => p.ClientId).ThenBy(p => p.Name)
            .ToListAsync(cancellationToken);

    public Task<bool> GrantToRoleAsync(Guid roleId, Guid permissionId, CancellationToken cancellationToken) =>
        InsertAsync(
            dbContext.RolePermissions.AnyAsync(rp => rp.RoleId == roleId && rp.PermissionId == permissionId, cancellationToken),
            () => dbContext.RolePermissions.Add(new RolePermission(roleId, permissionId)),
            cancellationToken);

    public async Task<bool> RevokeFromRoleAsync(Guid roleId, Guid permissionId, CancellationToken cancellationToken) =>
        await dbContext.RolePermissions
            .Where(rp => rp.RoleId == roleId && rp.PermissionId == permissionId)
            .ExecuteDeleteAsync(cancellationToken) > 0;

    public Task<bool> GrantToUserAsync(Guid userId, Guid permissionId, CancellationToken cancellationToken) =>
        InsertAsync(
            dbContext.UserPermissions.AnyAsync(up => up.UserId == userId && up.PermissionId == permissionId, cancellationToken),
            () => dbContext.UserPermissions.Add(new UserPermission(userId, permissionId)),
            cancellationToken);

    public async Task<bool> RevokeFromUserAsync(Guid userId, Guid permissionId, CancellationToken cancellationToken) =>
        await dbContext.UserPermissions
            .Where(up => up.UserId == userId && up.PermissionId == permissionId)
            .ExecuteDeleteAsync(cancellationToken) > 0;

    /// <summary>Inserts a grant unless it exists. Two concurrent grants of the same thing both end up "already granted".</summary>
    private async Task<bool> InsertAsync(Task<bool> exists, Action add, CancellationToken cancellationToken)
    {
        if (await exists)
        {
            return false;
        }

        add();
        try
        {
            await dbContext.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (DbUpdateException exception) when (IsUniqueViolation(exception))
        {
            dbContext.ChangeTracker.Clear();
            return false;
        }
    }

    /// <summary>SQL Server errors 2601 (unique index) and 2627 (primary key or unique constraint).</summary>
    private static bool IsUniqueViolation(DbUpdateException exception) =>
        exception.InnerException is SqlException { Number: 2601 or 2627 };
}
