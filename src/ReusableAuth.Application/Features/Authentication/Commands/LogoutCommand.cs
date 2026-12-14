using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Authentication.Commands;

/// <summary>Ends the current session and clears the sign-in cookie.</summary>
public sealed record LogoutCommand : ICommand;

internal sealed class LogoutCommandHandler(
    IAuditLog auditLog,
    ISessionRepository sessions,
    IAuthenticationCookieService cookies,
    IRequestContext requestContext,
    TimeProvider timeProvider,
    ILogger<LogoutCommandHandler> logger) : ICommandHandler<LogoutCommand>
{
    public async Task<Unit> Handle(LogoutCommand request, CancellationToken cancellationToken)
    {
        if (requestContext.SessionId is { } sessionId)
        {
            var session = await sessions.GetAsync(sessionId, cancellationToken);
            if (session is not null && session.UserId == requestContext.UserId)
            {
                session.Revoke(SessionRevocationReason.Logout, timeProvider.GetUtcNow());
                await sessions.SaveChangesAsync(cancellationToken);
                logger.LogInformation("User {UserId} signed out, session {SessionId}.", session.UserId, session.Id);
                await auditLog.RecordAsync(
                    new AuditEntry(AuditEvents.Logout) { UserId = session.UserId, TargetType = AuditTargets.Session, TargetId = session.Id.ToString() },
                    cancellationToken);
            }
        }

        await cookies.SignOutAsync(cancellationToken);
        return Unit.Value;
    }
}
