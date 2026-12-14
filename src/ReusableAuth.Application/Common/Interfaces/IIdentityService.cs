using ReusableAuth.Application.Common.Models;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Common.Interfaces;

/// <summary>Read model of a user account. Never exposes password hashes, stamps or other secrets.</summary>
public sealed record UserAccount(
    Guid Id,
    string Email,
    string? FirstName,
    string? LastName,
    bool EmailConfirmed,
    AccountStatus Status,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? LastLoginAtUtc);

public sealed record NewUserAccount(string Email, string? FirstName, string? LastName);

public sealed record IdentityFailure(string Code, string Description);

public sealed record IdentityOperationResult(bool Succeeded, IReadOnlyList<IdentityFailure> Errors)
{
    public static IdentityOperationResult Success { get; } = new(true, []);

    public static IdentityOperationResult Failed(params IdentityFailure[] errors) => new(false, errors);
}

public enum CredentialCheckStatus
{
    /// <summary>The password is correct and the account is not locked out.</summary>
    Valid,

    /// <summary>Unknown email or wrong password.</summary>
    Invalid,

    /// <summary>The account is temporarily locked after too many failures; the password was not checked.</summary>
    LockedOut,
}

/// <summary>
/// <see cref="User"/> is set only when <see cref="Status"/> is <see cref="CredentialCheckStatus.Valid"/>.
/// <see cref="AccountId"/> identifies a known account whose check failed, and <see cref="LockoutStarted"/> says this
/// failure locked it. Both are for the audit trail only: callers must not let them change the response.
/// </summary>
public sealed record CredentialCheckResult(
    CredentialCheckStatus Status,
    UserAccount? User,
    Guid? AccountId = null,
    bool LockoutStarted = false);

/// <summary>
/// User account operations backed by ASP.NET Core Identity. Tokens returned and accepted here are URL-safe strings.
/// </summary>
public interface IIdentityService
{
    /// <summary>Error code returned when a verification or reset token is invalid, expired or already used.</summary>
    public const string InvalidTokenCode = "InvalidToken";

    /// <summary>Error code returned by <see cref="ChangePasswordAsync"/> when the current password is wrong.</summary>
    public const string PasswordMismatchCode = "PasswordMismatch";

    Task<UserAccount?> FindByIdAsync(Guid userId, CancellationToken cancellationToken);

    Task<UserAccount?> FindByEmailAsync(string email, CancellationToken cancellationToken);

    /// <summary>Users ordered by email; <paramref name="search"/> matches the start of the email or a name.</summary>
    Task<PagedResult<UserAccount>> ListUsersAsync(string? search, PageRequest page, CancellationToken cancellationToken);

    Task<IReadOnlyList<string>> GetRolesAsync(Guid userId, CancellationToken cancellationToken);

    /// <summary>Checks a password against the password policy without creating anything.</summary>
    Task<IdentityOperationResult> ValidatePasswordAsync(string password, CancellationToken cancellationToken);

    /// <summary>Creates the user and assigns the role in one transaction.</summary>
    Task<(IdentityOperationResult Result, Guid UserId)> CreateUserAsync(
        NewUserAccount user,
        string password,
        string role,
        CancellationToken cancellationToken);

    /// <summary>
    /// Verifies credentials and applies lockout: a wrong password counts as a failed attempt, a correct one resets the count.
    /// Takes about the same time whether or not the email exists.
    /// </summary>
    Task<CredentialCheckResult> CheckCredentialsAsync(string email, string password, CancellationToken cancellationToken);

    Task RecordLoginAsync(Guid userId, DateTimeOffset loginAtUtc, CancellationToken cancellationToken);

    Task<string> GenerateEmailVerificationTokenAsync(Guid userId, CancellationToken cancellationToken);

    Task<IdentityOperationResult> ConfirmEmailAsync(Guid userId, string token, CancellationToken cancellationToken);

    Task<string> GeneratePasswordResetTokenAsync(Guid userId, CancellationToken cancellationToken);

    /// <summary>Resets the password, invalidates the token and clears any lockout.</summary>
    Task<IdentityOperationResult> ResetPasswordAsync(
        Guid userId,
        string token,
        string newPassword,
        CancellationToken cancellationToken);

    Task<IdentityOperationResult> ChangePasswordAsync(
        Guid userId,
        string currentPassword,
        string newPassword,
        CancellationToken cancellationToken);
}
