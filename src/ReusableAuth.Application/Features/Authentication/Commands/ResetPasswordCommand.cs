using System.Globalization;
using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Authentication.Commands;

/// <summary>Sets a new password with the single-use token from the reset email, then signs out every session.</summary>
/// <param name="UserId">The <c>userId</c> value from the reset link.</param>
/// <param name="Token">The <c>token</c> value from the reset link.</param>
/// <param name="NewPassword">Must satisfy the password policy.</param>
public sealed record ResetPasswordCommand(Guid UserId, string Token, string NewPassword) : ICommand;

internal sealed class ResetPasswordCommandHandler(
    IAuditLog auditLog,
    IIdentityService identityService,
    ISessionRepository sessions,
    TimeProvider timeProvider,
    ILogger<ResetPasswordCommandHandler> logger) : ICommandHandler<ResetPasswordCommand>
{
    public async Task<Unit> Handle(ResetPasswordCommand request, CancellationToken cancellationToken)
    {
        var user = await identityService.FindByIdAsync(request.UserId, cancellationToken);
        if (user is null)
        {
            throw ValidationException.For("token", AuthMessages.InvalidResetLink);
        }

        var result = await identityService.ResetPasswordAsync(user.Id, request.Token, request.NewPassword, cancellationToken);
        if (!result.Succeeded)
        {
            if (result.Errors.Any(e => e.Code == IIdentityService.InvalidTokenCode))
            {
                logger.LogWarning("Password reset failed for user {UserId}: invalid token.", user.Id);
                await auditLog.RecordAsync(
                    new AuditEntry(AuditEvents.PasswordReset, Succeeded: false)
                    {
                        UserId = user.Id,
                        Details = new Dictionary<string, string?> { ["reason"] = "invalid_token" },
                    },
                    cancellationToken);
                throw ValidationException.For("token", AuthMessages.InvalidResetLink);
            }

            throw new ValidationException(IdentityErrorMapper.ToApiErrors(result.Errors, "newPassword"));
        }

        var revoked = await sessions.RevokeAllAsync(
            user.Id, SessionRevocationReason.PasswordReset, timeProvider.GetUtcNow(), exceptSessionId: null, cancellationToken);

        logger.LogInformation("Password reset for user {UserId}; {Count} session(s) revoked.", user.Id, revoked);
        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.PasswordReset)
            {
                UserId = user.Id,
                Details = new Dictionary<string, string?> { ["sessionsRevoked"] = revoked.ToString(CultureInfo.InvariantCulture) },
            },
            cancellationToken);
        return Unit.Value;
    }
}
