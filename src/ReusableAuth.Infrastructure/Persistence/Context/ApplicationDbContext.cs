using Microsoft.EntityFrameworkCore;

namespace ReusableAuth.Infrastructure.Persistence.Context;

/// <summary>
/// Main EF Core context. Phase 2 changes the base type to IdentityDbContext and Phase 4 adds the OpenIddict entity sets.
/// Entity configurations live in Persistence/Configurations and are picked up automatically.
/// </summary>
public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options) : DbContext(options)
{
    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);
        modelBuilder.ApplyConfigurationsFromAssembly(typeof(ApplicationDbContext).Assembly);
    }
}
