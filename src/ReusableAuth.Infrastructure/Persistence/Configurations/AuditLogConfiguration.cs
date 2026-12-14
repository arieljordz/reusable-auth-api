using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using ReusableAuth.Domain.Entities;

namespace ReusableAuth.Infrastructure.Persistence.Configurations;

internal sealed class AuditLogConfiguration : IEntityTypeConfiguration<AuditLog>
{
    public void Configure(EntityTypeBuilder<AuditLog> builder)
    {
        builder.ToTable("AuditLogs");
        builder.HasKey(log => log.Id);
        builder.Property(log => log.Id).ValueGeneratedNever();

        builder.Property(log => log.EventType).HasMaxLength(AuditLog.EventTypeMaxLength).IsRequired();
        builder.Property(log => log.ClientId).HasMaxLength(AuditLog.ClientIdMaxLength);
        builder.Property(log => log.IpAddress).HasMaxLength(AuditLog.IpAddressMaxLength);
        builder.Property(log => log.UserAgent).HasMaxLength(AuditLog.UserAgentMaxLength);
        builder.Property(log => log.TargetType).HasMaxLength(AuditLog.TargetTypeMaxLength);
        builder.Property(log => log.TargetId).HasMaxLength(AuditLog.TargetIdMaxLength);
        builder.Property(log => log.Details).HasMaxLength(AuditLog.DetailsMaxLength);

        // No foreign keys: the trail must outlive the users, clients and roles it mentions.
        builder.HasIndex(log => log.OccurredAtUtc);
        builder.HasIndex(log => new { log.UserId, log.OccurredAtUtc });
        builder.HasIndex(log => new { log.ActorId, log.OccurredAtUtc });
        builder.HasIndex(log => new { log.EventType, log.OccurredAtUtc });
    }
}
