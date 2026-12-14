using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.Application.Features.Authentication.Commands;

/// <summary>Public self-registration. Always assigns the default role; the request cannot choose roles.</summary>
/// <param name="Email">Email address; also used as the username.</param>
/// <param name="Password">Must satisfy the password policy.</param>
/// <param name="FirstName">Optional given name.</param>
/// <param name="LastName">Optional family name.</param>
public sealed record RegisterCommand(string Email, string Password, string? FirstName, string? LastName) : ICommand;

internal sealed class RegisterCommandHandler(
    IAuditLog auditLog,
    IIdentityService identityService,
    AccountNotifier notifier,
    ILogger<RegisterCommandHandler> logger) : ICommandHandler<RegisterCommand>
{
    public async Task<Unit> Handle(RegisterCommand request, CancellationToken cancellationToken)
    {
        // Check the password policy before looking the email up, so a weak password is rejected the same way
        // for new and existing emails and the response does not reveal which emails are registered.
        var passwordCheck = await identityService.ValidatePasswordAsync(request.Password, cancellationToken);
        if (!passwordCheck.Succeeded)
        {
            throw new ValidationException(IdentityErrorMapper.ToApiErrors(passwordCheck.Errors, "password"));
        }

        var email = request.Email.Trim();
        var existing = await identityService.FindByEmailAsync(email, cancellationToken);
        if (existing is not null)
        {
            logger.LogInformation("Registration attempted for existing user {UserId}.", existing.Id);
            await auditLog.RecordAsync(
                new AuditEntry(AuditEvents.Registered, Succeeded: false)
                {
                    UserId = existing.Id,
                    Details = new Dictionary<string, string?> { ["reason"] = "already_registered" },
                },
                cancellationToken);
            await notifier.SendAlreadyRegisteredAsync(existing, cancellationToken);
            return Unit.Value;
        }

        var newUser = new NewUserAccount(email, Normalize(request.FirstName), Normalize(request.LastName));
        var (result, userId) = await identityService.CreateUserAsync(newUser, request.Password, SystemRoles.Default, cancellationToken);

        if (!result.Succeeded)
        {
            if (result.Errors.Any(e => e.Code is "DuplicateEmail" or "DuplicateUserName"))
            {
                // Lost a race with a concurrent registration for the same email: answer as for an existing account.
                return Unit.Value;
            }

            throw new ValidationException(IdentityErrorMapper.ToApiErrors(result.Errors, "password"));
        }

        logger.LogInformation("User {UserId} registered with role {Role}.", userId, SystemRoles.Default);
        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.Registered)
            {
                UserId = userId,
                Details = new Dictionary<string, string?> { ["role"] = SystemRoles.Default },
            },
            cancellationToken);

        var created = await identityService.FindByIdAsync(userId, cancellationToken)
            ?? throw new InvalidOperationException($"User {userId} was not found right after creation.");
        await notifier.SendVerificationAsync(created, cancellationToken);

        return Unit.Value;
    }

    private static string? Normalize(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
