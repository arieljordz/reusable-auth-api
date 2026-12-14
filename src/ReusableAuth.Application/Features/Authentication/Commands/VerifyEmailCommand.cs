using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.Application.Features.Authentication.Commands;

/// <summary>Confirms an email address with the token from the verification email.</summary>
/// <param name="UserId">The <c>userId</c> value from the verification link.</param>
/// <param name="Token">The <c>token</c> value from the verification link.</param>
public sealed record VerifyEmailCommand(Guid UserId, string Token) : ICommand;

internal sealed class VerifyEmailCommandHandler(
    IAuditLog auditLog,
    IIdentityService identityService,
    ILogger<VerifyEmailCommandHandler> logger) : ICommandHandler<VerifyEmailCommand>
{
    public async Task<Unit> Handle(VerifyEmailCommand request, CancellationToken cancellationToken)
    {
        var user = await identityService.FindByIdAsync(request.UserId, cancellationToken);

        // An already verified address means the token was used before: reject it like any other invalid token.
        if (user is null || user.EmailConfirmed)
        {
            throw ValidationException.For("token", AuthMessages.InvalidVerificationLink);
        }

        var result = await identityService.ConfirmEmailAsync(user.Id, request.Token, cancellationToken);
        if (!result.Succeeded)
        {
            logger.LogWarning("Email verification failed for user {UserId}.", user.Id);
            await auditLog.RecordAsync(new AuditEntry(AuditEvents.EmailVerified, Succeeded: false) { UserId = user.Id }, cancellationToken);
            throw ValidationException.For("token", AuthMessages.InvalidVerificationLink);
        }

        logger.LogInformation("Email verified for user {UserId}.", user.Id);
        await auditLog.RecordAsync(new AuditEntry(AuditEvents.EmailVerified) { UserId = user.Id }, cancellationToken);
        return Unit.Value;
    }
}
