using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Infrastructure.Identity;

namespace ReusableAuth.Infrastructure.Persistence.Context;

/// <summary>
/// Main EF Core context: ASP.NET Core Identity tables plus the platform's own tables. Phase 4 adds the OpenIddict entity sets.
/// Entity configurations live in Persistence/Configurations and are picked up automatically.
/// </summary>
public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
    : IdentityDbContext<ApplicationUser, ApplicationRole, Guid>(options)
{
    public DbSet<UserSession> UserSessions => Set<UserSession>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(ApplicationDbContext).Assembly);
    }
}
