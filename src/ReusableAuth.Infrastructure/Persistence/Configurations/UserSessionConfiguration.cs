using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Infrastructure.Identity;

namespace ReusableAuth.Infrastructure.Persistence.Configurations;

internal sealed class UserSessionConfiguration : IEntityTypeConfiguration<UserSession>
{
    public void Configure(EntityTypeBuilder<UserSession> builder)
    {
        builder.ToTable("UserSessions");

        builder.HasKey(s => s.Id);
        builder.Property(s => s.Id).ValueGeneratedNever();

        builder.Property(s => s.IpAddress).HasMaxLength(UserSession.IpAddressMaxLength);
        builder.Property(s => s.UserAgent).HasMaxLength(UserSession.UserAgentMaxLength);
        builder.Property(s => s.ClientId).HasMaxLength(UserSession.ClientIdMaxLength);
        builder.Property(s => s.RevocationReason).HasConversion<string>().HasMaxLength(32);

        builder.HasOne<ApplicationUser>()
            .WithMany()
            .HasForeignKey(s => s.UserId)
            .OnDelete(DeleteBehavior.Cascade);

        // Serves "active sessions of a user" (listing, revoke-all) and the per-request session check by primary key.
        builder.HasIndex(s => new { s.UserId, s.RevokedAtUtc, s.ExpiresAtUtc })
            .HasDatabaseName("IX_UserSessions_UserId_Active");
    }
}
