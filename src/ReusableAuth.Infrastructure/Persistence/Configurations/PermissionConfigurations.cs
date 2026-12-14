using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Infrastructure.Identity;
using ReusableAuth.Infrastructure.Persistence.Seed;

namespace ReusableAuth.Infrastructure.Persistence.Configurations;

internal sealed class PermissionConfiguration : IEntityTypeConfiguration<Permission>
{
    public void Configure(EntityTypeBuilder<Permission> builder)
    {
        builder.ToTable("Permissions");

        builder.HasKey(p => p.Id);
        builder.Property(p => p.Id).ValueGeneratedNever();
        builder.Property(p => p.Name).HasMaxLength(Permission.NameMaxLength).IsRequired();
        builder.Property(p => p.Description).HasMaxLength(Permission.DescriptionMaxLength);
        builder.Property(p => p.ClientId).HasMaxLength(Permission.ClientIdMaxLength);
        builder.Ignore(p => p.IsPlatform);

        // One name per application. SQL Server treats NULLs as equal in unique indexes, so platform permission names
        // (ClientId NULL) are unique too. The default collation is case-insensitive, so "products.view" cannot sit next
        // to "Products.View".
        // HasFilter(null) removes EF's default "IS NOT NULL" filter on unique indexes over nullable columns.
        builder.HasIndex(p => new { p.ClientId, p.Name })
            .IsUnique()
            .HasFilter(null)
            .HasDatabaseName("IX_Permissions_ClientId_Name");

        builder.HasData(PlatformPermissionSeed.Permissions);
    }
}

internal sealed class RolePermissionConfiguration : IEntityTypeConfiguration<RolePermission>
{
    public void Configure(EntityTypeBuilder<RolePermission> builder)
    {
        builder.ToTable("RolePermissions");
        builder.HasKey(rp => new { rp.RoleId, rp.PermissionId });

        builder.HasOne<ApplicationRole>()
            .WithMany()
            .HasForeignKey(rp => rp.RoleId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne<Permission>()
            .WithMany()
            .HasForeignKey(rp => rp.PermissionId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(rp => rp.PermissionId);

        builder.HasData(PlatformPermissionSeed.AdminGrants);
    }
}

internal sealed class UserPermissionConfiguration : IEntityTypeConfiguration<UserPermission>
{
    public void Configure(EntityTypeBuilder<UserPermission> builder)
    {
        builder.ToTable("UserPermissions");
        builder.HasKey(up => new { up.UserId, up.PermissionId });

        builder.HasOne<ApplicationUser>()
            .WithMany()
            .HasForeignKey(up => up.UserId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasOne<Permission>()
            .WithMany()
            .HasForeignKey(up => up.PermissionId)
            .OnDelete(DeleteBehavior.Cascade);

        builder.HasIndex(up => up.PermissionId);
    }
}
