using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Options;
using ReusableAuth.Application.Features.Authentication.DTOs;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Authentication.Commands;

/// <summary>
/// Signs in to the identity provider itself (cookie session). Client applications never call this to get tokens:
/// they use the OpenID Connect authorization code flow, which relies on this session.
/// </summary>
/// <param name="Email">Account email.</param>
/// <param name="Password">Account password.</param>
/// <param name="RememberMe">Keep the session across browser restarts (longer, persistent cookie).</param>
public sealed record LoginCommand(string Email, string Password, bool RememberMe) : ICommand<LoginResponse>;

internal sealed class LoginCommandHandler(
    IIdentityService identityService,
    ISessionRepository sessions,
    IAuthenticationCookieService cookies,
    IRequestContext requestContext,
    IAuditLog auditLog,
    TimeProvider timeProvider,
    IOptions<AccountOptions> options,
    ILogger<LoginCommandHandler> logger) : ICommandHandler<LoginCommand, LoginResponse>
{
    public async Task<LoginResponse> Handle(LoginCommand request, CancellationToken cancellationToken)
    {
        var check = await identityService.CheckCredentialsAsync(request.Email.Trim(), request.Password, cancellationToken);

        switch (check.Status)
        {
            case CredentialCheckStatus.Invalid:
                logger.LogWarning("Failed sign-in from {IpAddress}: invalid credentials.", requestContext.IpAddress);
                await AuditFailureAsync(check, "invalid_credentials", cancellationToken);
                throw new UnauthorizedException(AuthMessages.InvalidCredentials);

            case CredentialCheckStatus.LockedOut:
                // Same response as a wrong password: a distinct message would confirm the account exists.
                logger.LogWarning("Failed sign-in from {IpAddress}: account locked out.", requestContext.IpAddress);
                await AuditFailureAsync(check, "locked_out", cancellationToken);
                throw new UnauthorizedException(AuthMessages.InvalidCredentials);
        }

        // From here on the caller has proven the password, so account state can be disclosed.
        var user = check.User!;

        if (!user.EmailConfirmed)
        {
            logger.LogWarning("Sign-in refused for user {UserId}: email not verified.", user.Id);
            await auditLog.RecordAsync(LoginFailed(user.Id, "email_not_verified"), cancellationToken);
            throw new ForbiddenAccessException(AuthMessages.EmailNotVerified);
        }

        if (user.Status != AccountStatus.Active)
        {
            logger.LogWarning("Sign-in refused for user {UserId}: account {Status}.", user.Id, user.Status);
            await auditLog.RecordAsync(LoginFailed(user.Id, "account_" + user.Status.ToString().ToLowerInvariant()), cancellationToken);
            throw new ForbiddenAccessException(AuthMessages.AccountDisabled);
        }

        var now = timeProvider.GetUtcNow();
        var lifetime = request.RememberMe ? options.Value.PersistentSessionLifetime : options.Value.SessionLifetime;
        var session = UserSession.Start(
            user.Id, now, lifetime, request.RememberMe, requestContext.IpAddress, requestContext.UserAgent);

        await sessions.AddAsync(session, cancellationToken);
        await cookies.SignInAsync(user.Id, session, cancellationToken);
        await identityService.RecordLoginAsync(user.Id, now, cancellationToken);

        logger.LogInformation("User {UserId} signed in, session {SessionId}.", user.Id, session.Id);
        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.LoginSucceeded)
            {
                UserId = user.Id,
                TargetType = AuditTargets.Session,
                TargetId = session.Id.ToString(),
                Details = new Dictionary<string, string?> { ["persistent"] = request.RememberMe ? "true" : "false" },
            },
            cancellationToken);

        return new LoginResponse(user.Id, session.Id, session.ExpiresAtUtc);
    }

    /// <summary>Unknown emails are recorded without a user and without the address typed: it may be a password.</summary>
    private async Task AuditFailureAsync(CredentialCheckResult check, string reason, CancellationToken cancellationToken)
    {
        await auditLog.RecordAsync(LoginFailed(check.AccountId, check.AccountId is null ? "unknown_account" : reason), cancellationToken);

        if (check.LockoutStarted)
        {
            await auditLog.RecordAsync(new AuditEntry(AuditEvents.AccountLockedOut, Succeeded: false) { UserId = check.AccountId }, cancellationToken);
        }
    }

    private static AuditEntry LoginFailed(Guid? userId, string reason) =>
        new(AuditEvents.LoginFailed, Succeeded: false)
        {
            UserId = userId,
            Details = new Dictionary<string, string?> { ["reason"] = reason },
        };
}
