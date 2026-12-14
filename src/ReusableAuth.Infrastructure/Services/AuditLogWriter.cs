using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Services;

/// <summary>
/// Writes audit events to the AuditLogs table and to the application log (for log-based alerting). Each event is saved
/// through its own DbContext, so it never flushes, or is lost with, the caller's unsaved changes.
/// </summary>
internal sealed class AuditLogWriter(
    IServiceScopeFactory scopeFactory,
    IRequestContext requestContext,
    TimeProvider timeProvider,
    ILogger<AuditLogWriter> logger) : IAuditLog
{
    /// <summary>Events worth a warning in the application log, for alerting.</summary>
    private static readonly HashSet<string> SecurityEvents =
    [
        AuditEvents.AccountLockedOut,
        AuditEvents.TokenReuse,
        AuditEvents.AccessDenied,
        AuditEvents.EscalationDenied,
    ];

    public async Task RecordAsync(AuditEntry entry, CancellationToken cancellationToken)
    {
        var actorId = entry.ActorId ?? requestContext.UserId;
        var level = !entry.Succeeded || SecurityEvents.Contains(entry.EventType) ? LogLevel.Warning : LogLevel.Information;
        logger.Log(
            level,
            "Audit {AuditEvent} {AuditOutcome}: user {UserId}, actor {ActorId}, client {ClientId}, {TargetType} {TargetId}, from {IpAddress}.",
            entry.EventType, entry.Succeeded ? "succeeded" : "failed", entry.UserId, actorId, entry.ClientId,
            entry.TargetType, entry.TargetId, requestContext.IpAddress);

        try
        {
            var log = AuditLog.Record(
                timeProvider.GetUtcNow(),
                entry.EventType,
                entry.Succeeded,
                entry.UserId,
                actorId,
                entry.ClientId,
                requestContext.IpAddress,
                requestContext.UserAgent,
                entry.TargetType,
                entry.TargetId,
                entry.Details is { Count: > 0 } details ? JsonSerializer.Serialize(details) : null);

            await using var scope = scopeFactory.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            db.AuditLogs.Add(log);

            // Not the request's token: an event that happened is recorded even if the caller disconnects.
            await db.SaveChangesAsync(CancellationToken.None);
        }
        catch (Exception exception)
        {
            logger.LogError(exception, "Could not store audit event {AuditEvent}.", entry.EventType);
        }
    }
}
