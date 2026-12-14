using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Infrastructure.Identity;

namespace ReusableAuth.Infrastructure.Persistence.Context;

/// <summary>
/// Main EF Core context: ASP.NET Core Identity tables, the OpenIddict tables (applications, authorizations, scopes,
/// tokens; Guid keys) and the platform's own tables. Entity configurations live in Persistence/Configurations and are
/// picked up automatically.
/// </summary>
public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
    : IdentityDbContext<ApplicationUser, ApplicationRole, Guid>(options)
{
    public DbSet<UserSession> UserSessions => Set<UserSession>();

    public DbSet<Permission> Permissions => Set<Permission>();

    public DbSet<RolePermission> RolePermissions => Set<RolePermission>();

    public DbSet<UserPermission> UserPermissions => Set<UserPermission>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.UseOpenIddict<Guid>();
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(ApplicationDbContext).Assembly);
    }
}
