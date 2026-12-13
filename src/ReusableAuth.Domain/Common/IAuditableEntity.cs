namespace ReusableAuth.Domain.Common;

/// <summary>
/// Entities that record when they were created and last modified. All timestamps are UTC.
/// </summary>
public interface IAuditableEntity
{
    DateTimeOffset CreatedAtUtc { get; set; }

    DateTimeOffset? UpdatedAtUtc { get; set; }
}
