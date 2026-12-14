using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Authentication.Commands;

/// <summary>
/// Sends a password reset email if a verified, active account exists. The response never says which.
/// </summary>
/// <param name="Email">Account email.</param>
public sealed record ForgotPasswordCommand(string Email) : ICommand;

internal sealed class ForgotPasswordCommandHandler(
    IAuditLog auditLog,
    IIdentityService identityService,
    AccountNotifier notifier) : ICommandHandler<ForgotPasswordCommand>
{
    public async Task<Unit> Handle(ForgotPasswordCommand request, CancellationToken cancellationToken)
    {
        var user = await identityService.FindByEmailAsync(request.Email.Trim(), cancellationToken);

        // Only verified addresses receive reset links: an unverified address has not proven it belongs to the user.
        // Unknown emails are not recorded: there is no account to attach them to, and the address may be mistyped.
        if (user is null)
        {
            return Unit.Value;
        }

        var eligible = user is { EmailConfirmed: true, Status: AccountStatus.Active };
        if (eligible)
        {
            await notifier.SendPasswordResetAsync(user, cancellationToken);
        }

        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.PasswordResetRequested, eligible)
            {
                UserId = user.Id,
                Details = eligible ? null : new Dictionary<string, string?> { ["reason"] = user.EmailConfirmed ? "account_inactive" : "email_not_verified" },
            },
            cancellationToken);

        return Unit.Value;
    }
}
