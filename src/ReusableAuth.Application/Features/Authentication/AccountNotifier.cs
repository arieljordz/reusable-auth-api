using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Options;

namespace ReusableAuth.Application.Features.Authentication;

/// <summary>
/// Sends account emails, at most one of each kind per account per <see cref="AccountOptions.EmailCooldown"/>.
/// A throttled send is skipped silently: callers always return the same response either way.
/// </summary>
internal sealed class AccountNotifier(
    IIdentityService identityService,
    IEmailSender emailSender,
    IAccountLinkGenerator links,
    IActionThrottle throttle,
    IOptions<AccountOptions> options,
    ILogger<AccountNotifier> logger)
{
    private readonly AccountOptions _options = options.Value;

    public async Task SendVerificationAsync(UserAccount user, CancellationToken cancellationToken)
    {
        if (!await throttle.TryAcquireAsync($"email:verify:{user.Id:N}", _options.EmailCooldown, cancellationToken))
        {
            logger.LogInformation("Verification email for user {UserId} skipped: cooldown active.", user.Id);
            return;
        }

        var token = await identityService.GenerateEmailVerificationTokenAsync(user.Id, cancellationToken);
        var link = links.EmailVerification(user.Id, token);
        await emailSender.SendAsync(
            AccountEmails.Verification(user.Email, user.FirstName, link, _options.EmailVerificationTokenLifetime),
            cancellationToken);

        logger.LogInformation("Verification email sent to user {UserId}.", user.Id);
    }

    public async Task SendPasswordResetAsync(UserAccount user, CancellationToken cancellationToken)
    {
        if (!await throttle.TryAcquireAsync($"email:reset:{user.Id:N}", _options.EmailCooldown, cancellationToken))
        {
            logger.LogInformation("Password reset email for user {UserId} skipped: cooldown active.", user.Id);
            return;
        }

        var token = await identityService.GeneratePasswordResetTokenAsync(user.Id, cancellationToken);
        var link = links.PasswordReset(user.Id, token);
        await emailSender.SendAsync(
            AccountEmails.PasswordReset(user.Email, user.FirstName, link, _options.PasswordResetTokenLifetime),
            cancellationToken);

        logger.LogInformation("Password reset email sent to user {UserId}.", user.Id);
    }

    public async Task SendAlreadyRegisteredAsync(UserAccount user, CancellationToken cancellationToken)
    {
        if (!await throttle.TryAcquireAsync($"email:duplicate:{user.Id:N}", _options.EmailCooldown, cancellationToken))
        {
            return;
        }

        await emailSender.SendAsync(AccountEmails.AlreadyRegistered(user.Email, user.FirstName), cancellationToken);
        logger.LogInformation("Duplicate registration notice sent to user {UserId}.", user.Id);
    }
}
