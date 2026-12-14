using ReusableAuth.Application.Common.Interfaces;

namespace ReusableAuth.UnitTests.TestDoubles;

/// <summary>Keeps every recorded audit entry in memory.</summary>
public sealed class RecordingAuditLog : IAuditLog
{
    public List<AuditEntry> Entries { get; } = [];

    public Task RecordAsync(AuditEntry entry, CancellationToken cancellationToken)
    {
        Entries.Add(entry);
        return Task.CompletedTask;
    }
}
