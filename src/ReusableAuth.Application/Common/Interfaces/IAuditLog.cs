using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.Application.Common.Interfaces;

/// <summary>
/// A security event to record. The actor, IP address and user agent come from the current request. Put identifiers
/// and short labels in <see cref="Details"/>; never passwords, tokens, secrets or what a user typed into a failed login.
/// </summary>
public sealed record AuditEntry(string EventType, bool Succeeded = true)
{
    /// <summary>The account the event is about.</summary>
    public Guid? UserId { get; init; }

    public string? ClientId { get; init; }

    public string? TargetType { get; init; }

    public string? TargetId { get; init; }

    public IReadOnlyDictionary<string, string?>? Details { get; init; }

    /// <summary>The acting user when there is no signed-in caller to take it from (startup tasks).</summary>
    public Guid? ActorId { get; init; }
}

/// <summary>
/// Records audit events. Recording never fails the caller's operation: if the audit store is unavailable the event is
/// still written to the application log, and the error with it.
/// </summary>
public interface IAuditLog
{
    Task RecordAsync(AuditEntry entry, CancellationToken cancellationToken);
}

/// <summary>Audit log filters; every one is optional. Times are inclusive-from, exclusive-to.</summary>
public sealed record AuditLogFilter(
    Guid? UserId = null,
    Guid? ActorId = null,
    string? EventType = null,
    string? ClientId = null,
    bool? Succeeded = null,
    DateTimeOffset? FromUtc = null,
    DateTimeOffset? ToUtc = null);

public sealed record AuditLogRecord(
    Guid Id,
    DateTimeOffset OccurredAtUtc,
    string EventType,
    bool Succeeded,
    Guid? UserId,
    Guid? ActorId,
    string? ClientId,
    string? IpAddress,
    string? UserAgent,
    string? TargetType,
    string? TargetId,
    IReadOnlyDictionary<string, string?>? Details);

public interface IAuditLogReader
{
    /// <summary>Newest first.</summary>
    Task<PagedResult<AuditLogRecord>> ListAsync(AuditLogFilter filter, PageRequest page, CancellationToken cancellationToken);
}
