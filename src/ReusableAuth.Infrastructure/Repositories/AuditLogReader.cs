using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Repositories;

internal sealed class AuditLogReader(ApplicationDbContext db) : IAuditLogReader
{
    public async Task<PagedResult<AuditLogRecord>> ListAsync(
        AuditLogFilter filter, PageRequest page, CancellationToken cancellationToken)
    {
        var query = db.AuditLogs.AsNoTracking();

        if (filter.UserId is { } userId)
        {
            query = query.Where(log => log.UserId == userId);
        }

        if (filter.ActorId is { } actorId)
        {
            query = query.Where(log => log.ActorId == actorId);
        }

        if (!string.IsNullOrEmpty(filter.EventType))
        {
            query = query.Where(log => log.EventType == filter.EventType);
        }

        if (!string.IsNullOrEmpty(filter.ClientId))
        {
            query = query.Where(log => log.ClientId == filter.ClientId);
        }

        if (filter.Succeeded is { } succeeded)
        {
            query = query.Where(log => log.Succeeded == succeeded);
        }

        if (filter.FromUtc is { } from)
        {
            query = query.Where(log => log.OccurredAtUtc >= from);
        }

        if (filter.ToUtc is { } to)
        {
            query = query.Where(log => log.OccurredAtUtc < to);
        }

        var total = await query.CountAsync(cancellationToken);
        var logs = await query
            .OrderByDescending(log => log.OccurredAtUtc).ThenByDescending(log => log.Id)
            .Skip(page.Skip).Take(page.PageSize)
            .ToListAsync(cancellationToken);

        var items = logs.Select(log => new AuditLogRecord(
            log.Id, log.OccurredAtUtc, log.EventType, log.Succeeded, log.UserId, log.ActorId, log.ClientId, log.IpAddress,
            log.UserAgent, log.TargetType, log.TargetId, ParseDetails(log.Details))).ToList();

        return new PagedResult<AuditLogRecord>(items, page.Page, page.PageSize, total);
    }

    private static IReadOnlyDictionary<string, string?>? ParseDetails(string? details)
    {
        if (string.IsNullOrEmpty(details))
        {
            return null;
        }

        try
        {
            return JsonSerializer.Deserialize<Dictionary<string, string?>>(details);
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
