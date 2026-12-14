using FluentValidation;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Common.Validation;
using ReusableAuth.Domain.Entities;

namespace ReusableAuth.Application.Features.AuditLogs;

public sealed record AuditLogDto(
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

/// <summary>Audit events, newest first. Every filter is optional; <paramref name="To"/> is exclusive.</summary>
public sealed record ListAuditLogsQuery(
    Guid? UserId = null,
    Guid? ActorId = null,
    string? EventType = null,
    string? ClientId = null,
    bool? Succeeded = null,
    DateTimeOffset? From = null,
    DateTimeOffset? To = null,
    int Page = 1,
    int PageSize = PageRequest.DefaultPageSize) : IQuery<PagedResult<AuditLogDto>>, IPagedQuery
{
    string? IPagedQuery.Search => null;
}

internal sealed class ListAuditLogsQueryHandler(IAuditLogReader reader)
    : IQueryHandler<ListAuditLogsQuery, PagedResult<AuditLogDto>>
{
    public async Task<PagedResult<AuditLogDto>> Handle(ListAuditLogsQuery request, CancellationToken cancellationToken)
    {
        var filter = new AuditLogFilter(
            request.UserId, request.ActorId, request.EventType?.Trim(), request.ClientId?.Trim(), request.Succeeded,
            request.From?.ToUniversalTime(), request.To?.ToUniversalTime());

        var page = await reader.ListAsync(filter, request.ToPageRequest(), cancellationToken);
        return page.Map(log => new AuditLogDto(
            log.Id, log.OccurredAtUtc, log.EventType, log.Succeeded, log.UserId, log.ActorId, log.ClientId, log.IpAddress,
            log.UserAgent, log.TargetType, log.TargetId, log.Details));
    }
}

public sealed class ListAuditLogsQueryValidator : AbstractValidator<ListAuditLogsQuery>
{
    public ListAuditLogsQueryValidator()
    {
        this.ValidatePaging();
        RuleFor(x => x.EventType).MaximumLength(AuditLog.EventTypeMaxLength)
            .WithMessage($"Event type must be at most {AuditLog.EventTypeMaxLength} characters.");
        RuleFor(x => x.ClientId).MaximumLength(AuditLog.ClientIdMaxLength)
            .WithMessage($"Client id must be at most {AuditLog.ClientIdMaxLength} characters.");
        RuleFor(x => x.To).GreaterThan(x => x.From).When(x => x.From is not null && x.To is not null)
            .WithMessage("To must be later than From.");
    }
}
