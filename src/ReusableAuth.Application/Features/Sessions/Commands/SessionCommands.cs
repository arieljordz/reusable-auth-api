using System.Globalization;
using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Sessions.Commands;

/// <summary>Revokes one of the current user's sessions. Revoking the current session also signs out.</summary>
public sealed record RevokeSessionCommand(Guid SessionId) : ICommand;

/// <summary>Revokes every session of the current user except the one making the request. Returns how many were revoked.</summary>
public sealed record RevokeOtherSessionsCommand : ICommand<int>;

internal sealed class RevokeSessionCommandHandler(
    IAuditLog auditLog,
    ISessionRepository sessions,
    IAuthenticationCookieService cookies,
    IRequestContext requestContext,
    TimeProvider timeProvider,
    ILogger<RevokeSessionCommandHandler> logger) : ICommandHandler<RevokeSessionCommand>
{
    public async Task<Unit> Handle(RevokeSessionCommand request, CancellationToken cancellationToken)
    {
        var userId = requestContext.RequireUserId();
        var now = timeProvider.GetUtcNow();
        var session = await sessions.GetAsync(request.SessionId, cancellationToken);

        // Another user's session gets the same 404 as a missing one, so session ids cannot be probed.
        if (session is null || session.UserId != userId || !session.IsActive(now))
        {
            throw new NotFoundException("Session was not found.");
        }

        session.Revoke(SessionRevocationReason.RevokedByUser, now);
        await sessions.SaveChangesAsync(cancellationToken);
        logger.LogInformation("User {UserId} revoked session {SessionId}.", userId, session.Id);
        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.SessionRevoked) { UserId = userId, TargetType = AuditTargets.Session, TargetId = session.Id.ToString() },
            cancellationToken);

        if (session.Id == requestContext.SessionId)
        {
            await cookies.SignOutAsync(cancellationToken);
        }

        return Unit.Value;
    }
}

internal sealed class RevokeOtherSessionsCommandHandler(
    IAuditLog auditLog,
    ISessionRepository sessions,
    IRequestContext requestContext,
    TimeProvider timeProvider,
    ILogger<RevokeOtherSessionsCommandHandler> logger) : ICommandHandler<RevokeOtherSessionsCommand, int>
{
    public async Task<int> Handle(RevokeOtherSessionsCommand request, CancellationToken cancellationToken)
    {
        var userId = requestContext.RequireUserId();
        var revoked = await sessions.RevokeAllAsync(
            userId, SessionRevocationReason.RevokedByUser, timeProvider.GetUtcNow(), requestContext.SessionId, cancellationToken);

        logger.LogInformation("User {UserId} revoked {Count} other session(s).", userId, revoked);
        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.SessionRevoked)
            {
                UserId = userId,
                Details = new Dictionary<string, string?> { ["scope"] = "others", ["count"] = revoked.ToString(CultureInfo.InvariantCulture) },
            },
            cancellationToken);
        return revoked;
    }
}
