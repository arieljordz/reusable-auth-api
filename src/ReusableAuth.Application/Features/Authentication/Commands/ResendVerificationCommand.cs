using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Authentication.Commands;

/// <summary>Sends a new verification email if the account exists and is unverified. The response never says which.</summary>
/// <param name="Email">Account email.</param>
public sealed record ResendVerificationCommand(string Email) : ICommand;

internal sealed class ResendVerificationCommandHandler(
    IIdentityService identityService,
    AccountNotifier notifier) : ICommandHandler<ResendVerificationCommand>
{
    public async Task<Unit> Handle(ResendVerificationCommand request, CancellationToken cancellationToken)
    {
        var user = await identityService.FindByEmailAsync(request.Email.Trim(), cancellationToken);
        if (user is { EmailConfirmed: false, Status: AccountStatus.Active })
        {
            await notifier.SendVerificationAsync(user, cancellationToken);
        }

        return Unit.Value;
    }
}
