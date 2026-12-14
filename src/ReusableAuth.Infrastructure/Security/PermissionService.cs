using Microsoft.EntityFrameworkCore;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Security;

/// <summary>
/// Effective permissions straight from the database: role grants plus direct grants. Scoped, so each request reads
/// current data once per user and then reuses it.
/// </summary>
internal sealed class PermissionService(ApplicationDbContext dbContext) : IPermissionService
{
    private static readonly IReadOnlySet<string> AllPlatformPermissions =
        PlatformPermissions.All.ToHashSet(StringComparer.Ordinal);

    private readonly Dictionary<Guid, UserAuthority> _authorities = [];

    public async Task<UserAuthority> GetAuthorityAsync(Guid userId, CancellationToken cancellationToken)
    {
        if (_authorities.TryGetValue(userId, out var cached))
        {
            return cached;
        }

        var account = await dbContext.Users.AsNoTracking()
            .Where(u => u.Id == userId)
            .Select(u => new
            {
                IsActive = u.Status == AccountStatus.Active && u.EmailConfirmed,
                Roles = dbContext.UserRoles
                    .Where(ur => ur.UserId == u.Id)
                    .Join(dbContext.Roles, ur => ur.RoleId, r => r.Id, (_, r) => r.Name!)
                    .ToList(),
            })
            .FirstOrDefaultAsync(cancellationToken);

        UserAuthority authority;
        if (account is null)
        {
            authority = UserAuthority.None;
        }
        else
        {
            var roles = account.Roles.ToHashSet(StringComparer.Ordinal);
            IReadOnlySet<string> permissions = !account.IsActive
                ? new HashSet<string>(StringComparer.Ordinal)
                : roles.Contains(SystemRoles.SuperAdmin)
                    ? AllPlatformPermissions
                    : (await GrantedNamesAsync(userId, clientId: null, cancellationToken)).ToHashSet(StringComparer.Ordinal);
            authority = new UserAuthority(account.IsActive, roles, permissions);
        }

        _authorities[userId] = authority;
        return authority;
    }

    public async Task<IReadOnlyList<string>> GetClientPermissionsAsync(
        Guid userId,
        string clientId,
        CancellationToken cancellationToken)
    {
        var isActive = await dbContext.Users.AsNoTracking()
            .AnyAsync(u => u.Id == userId && u.Status == AccountStatus.Active && u.EmailConfirmed, cancellationToken);

        return isActive ? await GrantedNamesAsync(userId, clientId, cancellationToken) : [];
    }

    /// <summary>Names of the permissions of one client (null: the platform) granted to the user directly or through a role.</summary>
    private async Task<List<string>> GrantedNamesAsync(Guid userId, string? clientId, CancellationToken cancellationToken)
    {
        var permissions = clientId is null
            ? dbContext.Permissions.Where(p => p.ClientId == null)
            : dbContext.Permissions.Where(p => p.ClientId == clientId);

        return await permissions
            .Where(p =>
                dbContext.UserPermissions.Any(up => up.UserId == userId && up.PermissionId == p.Id)
                || dbContext.RolePermissions.Any(rp => rp.PermissionId == p.Id
                    && dbContext.UserRoles.Any(ur => ur.UserId == userId && ur.RoleId == rp.RoleId)))
            .OrderBy(p => p.Name)
            .Select(p => p.Name)
            .ToListAsync(cancellationToken);
    }
}
