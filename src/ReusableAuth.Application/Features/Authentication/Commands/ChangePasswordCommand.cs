using System.Globalization;
using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Authentication.Commands;

/// <summary>Changes the signed-in user's password and signs out their other sessions.</summary>
/// <param name="CurrentPassword">The password in use now.</param>
/// <param name="NewPassword">Must satisfy the password policy and differ from the current one.</param>
public sealed record ChangePasswordCommand(string CurrentPassword, string NewPassword) : ICommand;

internal sealed class ChangePasswordCommandHandler(
    IAuditLog auditLog,
    IIdentityService identityService,
    ISessionRepository sessions,
    IRequestContext requestContext,
    TimeProvider timeProvider,
    ILogger<ChangePasswordCommandHandler> logger) : ICommandHandler<ChangePasswordCommand>
{
    public async Task<Unit> Handle(ChangePasswordCommand request, CancellationToken cancellationToken)
    {
        var userId = requestContext.RequireUserId();

        var result = await identityService.ChangePasswordAsync(
            userId, request.CurrentPassword, request.NewPassword, cancellationToken);

        if (!result.Succeeded)
        {
            if (result.Errors.Any(e => e.Code == IIdentityService.PasswordMismatchCode))
            {
                logger.LogWarning("Password change failed for user {UserId}: wrong current password.", userId);
                await auditLog.RecordAsync(
                    new AuditEntry(AuditEvents.PasswordChanged, Succeeded: false)
                    {
                        UserId = userId,
                        Details = new Dictionary<string, string?> { ["reason"] = "wrong_current_password" },
                    },
                    cancellationToken);
                throw ValidationException.For("currentPassword", AuthMessages.CurrentPasswordIncorrect);
            }

            throw new ValidationException(IdentityErrorMapper.ToApiErrors(result.Errors, "newPassword"));
        }

        var revoked = await sessions.RevokeAllAsync(
            userId, SessionRevocationReason.PasswordChanged, timeProvider.GetUtcNow(), requestContext.SessionId, cancellationToken);

        logger.LogInformation("Password changed for user {UserId}; {Count} other session(s) revoked.", userId, revoked);
        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.PasswordChanged)
            {
                UserId = userId,
                Details = new Dictionary<string, string?> { ["sessionsRevoked"] = revoked.ToString(CultureInfo.InvariantCulture) },
            },
            cancellationToken);
        return Unit.Value;
    }
}
