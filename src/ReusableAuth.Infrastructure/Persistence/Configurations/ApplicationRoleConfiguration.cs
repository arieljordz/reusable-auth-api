using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using ReusableAuth.Infrastructure.Identity;
using ReusableAuth.Infrastructure.Persistence.Seed;

namespace ReusableAuth.Infrastructure.Persistence.Configurations;

internal sealed class ApplicationRoleConfiguration : IEntityTypeConfiguration<ApplicationRole>
{
    public void Configure(EntityTypeBuilder<ApplicationRole> builder)
    {
        builder.Property(r => r.Description).HasMaxLength(256);
        builder.Property(r => r.IsSystemRole).IsRequired();
        builder.Property(r => r.CreatedAtUtc).IsRequired();

        builder.HasData(SystemRoleSeed.Roles);
    }
}
