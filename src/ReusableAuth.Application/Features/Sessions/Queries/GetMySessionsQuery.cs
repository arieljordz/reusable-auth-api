using Mapster;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Features.Sessions.DTOs;

namespace ReusableAuth.Application.Features.Sessions.Queries;

/// <summary>Lists the current user's active sessions, newest first.</summary>
public sealed record GetMySessionsQuery : IQuery<IReadOnlyList<SessionDto>>;

internal sealed class GetMySessionsQueryHandler(
    ISessionRepository sessions,
    IRequestContext requestContext,
    TimeProvider timeProvider,
    TypeAdapterConfig mapping) : IQueryHandler<GetMySessionsQuery, IReadOnlyList<SessionDto>>
{
    public async Task<IReadOnlyList<SessionDto>> Handle(GetMySessionsQuery request, CancellationToken cancellationToken)
    {
        var userId = requestContext.RequireUserId();
        var active = await sessions.ListActiveAsync(userId, timeProvider.GetUtcNow(), cancellationToken);

        return active
            .Select(session => session.Adapt<SessionDto>(mapping) with { IsCurrent = session.Id == requestContext.SessionId })
            .ToList();
    }
}
