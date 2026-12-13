using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Authentication.Commands;

/// <summary>
/// Sends a password reset email if a verified, active account exists. The response never says which.
/// </summary>
/// <param name="Email">Account email.</param>
public sealed record ForgotPasswordCommand(string Email) : ICommand;

internal sealed class ForgotPasswordCommandHandler(
    IIdentityService identityService,
    AccountNotifier notifier) : ICommandHandler<ForgotPasswordCommand>
{
    public async Task<Unit> Handle(ForgotPasswordCommand request, CancellationToken cancellationToken)
    {
        var user = await identityService.FindByEmailAsync(request.Email.Trim(), cancellationToken);

        // Only verified addresses receive reset links: an unverified address has not proven it belongs to the user.
        if (user is { EmailConfirmed: true, Status: AccountStatus.Active })
        {
            await notifier.SendPasswordResetAsync(user, cancellationToken);
        }

        return Unit.Value;
    }
}
