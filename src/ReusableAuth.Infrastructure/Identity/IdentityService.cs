using System.Text;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Identity;

internal sealed class IdentityService(
    UserManager<ApplicationUser> userManager,
    ApplicationDbContext dbContext) : IIdentityService
{
    // Hash of a random value, verified when the email is unknown so the response time matches a real check.
    private static readonly Lazy<string> TimingHash = new(() =>
        new PasswordHasher<ApplicationUser>().HashPassword(new ApplicationUser(), Guid.NewGuid().ToString("N")));

    public async Task<UserAccount?> FindByIdAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await userManager.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == userId, cancellationToken);
        return user is null ? null : ToAccount(user);
    }

    public async Task<UserAccount?> FindByEmailAsync(string email, CancellationToken cancellationToken)
    {
        var normalized = userManager.NormalizeEmail(email);
        var user = await userManager.Users.AsNoTracking()
            .FirstOrDefaultAsync(u => u.NormalizedEmail == normalized, cancellationToken);
        return user is null ? null : ToAccount(user);
    }

    public async Task<PagedResult<UserAccount>> ListUsersAsync(string? search, PageRequest page, CancellationToken cancellationToken)
    {
        var query = userManager.Users.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(search))
        {
            var term = search.Trim();
            var normalized = userManager.NormalizeEmail(term) ?? string.Empty;
            query = query.Where(u => u.NormalizedEmail!.StartsWith(normalized)
                                     || u.FirstName!.StartsWith(term)
                                     || u.LastName!.StartsWith(term));
        }

        var total = await query.CountAsync(cancellationToken);
        var users = await query.OrderBy(u => u.NormalizedEmail).Skip(page.Skip).Take(page.PageSize)
            .ToListAsync(cancellationToken);

        return new PagedResult<UserAccount>([.. users.Select(ToAccount)], page.Page, page.PageSize, total);
    }

    public async Task<IReadOnlyList<string>> GetRolesAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await RequireUserAsync(userId);
        return (await userManager.GetRolesAsync(user)).Order(StringComparer.Ordinal).ToList();
    }

    public async Task<IdentityOperationResult> ValidatePasswordAsync(string password, CancellationToken cancellationToken)
    {
        var errors = new List<IdentityError>();
        foreach (var validator in userManager.PasswordValidators)
        {
            var result = await validator.ValidateAsync(userManager, new ApplicationUser(), password);
            errors.AddRange(result.Errors);
        }

        return errors.Count == 0 ? IdentityOperationResult.Success : Failed(errors);
    }

    public async Task<(IdentityOperationResult Result, Guid UserId)> CreateUserAsync(
        NewUserAccount newUser,
        string password,
        string role,
        CancellationToken cancellationToken)
    {
        // Retries on transient SQL errors re-run the whole unit, so the user and role assignment commit together or not at all.
        var strategy = dbContext.Database.CreateExecutionStrategy();
        return await strategy.ExecuteAsync(async () =>
        {
            dbContext.ChangeTracker.Clear();
            await using var transaction = await dbContext.Database.BeginTransactionAsync(cancellationToken);

            var user = new ApplicationUser
            {
                UserName = newUser.Email,
                Email = newUser.Email,
                FirstName = newUser.FirstName,
                LastName = newUser.LastName,
            };

            var created = await userManager.CreateAsync(user, password);
            if (!created.Succeeded)
            {
                return (Failed(created.Errors), Guid.Empty);
            }

            var assigned = await userManager.AddToRoleAsync(user, role);
            if (!assigned.Succeeded)
            {
                await transaction.RollbackAsync(cancellationToken);
                return (Failed(assigned.Errors), Guid.Empty);
            }

            await transaction.CommitAsync(cancellationToken);
            return (IdentityOperationResult.Success, user.Id);
        });
    }

    public async Task<CredentialCheckResult> CheckCredentialsAsync(
        string email,
        string password,
        CancellationToken cancellationToken)
    {
        var user = await userManager.FindByEmailAsync(email);
        if (user is null)
        {
            userManager.PasswordHasher.VerifyHashedPassword(new ApplicationUser(), TimingHash.Value, password);
            return new CredentialCheckResult(CredentialCheckStatus.Invalid, null);
        }

        if (await userManager.IsLockedOutAsync(user))
        {
            return new CredentialCheckResult(CredentialCheckStatus.LockedOut, null, user.Id);
        }

        if (!await userManager.CheckPasswordAsync(user, password))
        {
            var lockoutStarted = false;
            if (await userManager.GetLockoutEnabledAsync(user))
            {
                await userManager.AccessFailedAsync(user);
                lockoutStarted = await userManager.IsLockedOutAsync(user);
            }

            return new CredentialCheckResult(CredentialCheckStatus.Invalid, null, user.Id, lockoutStarted);
        }

        if (await userManager.GetAccessFailedCountAsync(user) > 0)
        {
            await userManager.ResetAccessFailedCountAsync(user);
        }

        return new CredentialCheckResult(CredentialCheckStatus.Valid, ToAccount(user));
    }

    public Task RecordLoginAsync(Guid userId, DateTimeOffset loginAtUtc, CancellationToken cancellationToken) =>
        dbContext.Users
            .Where(u => u.Id == userId)
            .ExecuteUpdateAsync(setters => setters.SetProperty(u => u.LastLoginAtUtc, loginAtUtc), cancellationToken);

    public async Task<string> GenerateEmailVerificationTokenAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await RequireUserAsync(userId);
        return Encode(await userManager.GenerateEmailConfirmationTokenAsync(user));
    }

    public async Task<IdentityOperationResult> ConfirmEmailAsync(Guid userId, string token, CancellationToken cancellationToken)
    {
        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || Decode(token) is not { } rawToken)
        {
            return InvalidToken();
        }

        return Map(await userManager.ConfirmEmailAsync(user, rawToken));
    }

    public async Task<string> GeneratePasswordResetTokenAsync(Guid userId, CancellationToken cancellationToken)
    {
        var user = await RequireUserAsync(userId);
        return Encode(await userManager.GeneratePasswordResetTokenAsync(user));
    }

    public async Task<IdentityOperationResult> ResetPasswordAsync(
        Guid userId,
        string token,
        string newPassword,
        CancellationToken cancellationToken)
    {
        var user = await userManager.FindByIdAsync(userId.ToString());
        if (user is null || Decode(token) is not { } rawToken)
        {
            return InvalidToken();
        }

        // ResetPasswordAsync rotates the security stamp, which invalidates this token and any other outstanding one.
        var result = await userManager.ResetPasswordAsync(user, rawToken, newPassword);
        if (!result.Succeeded)
        {
            return Map(result);
        }

        // Proving control of the mailbox clears a lockout caused by someone guessing the old password.
        await userManager.ResetAccessFailedCountAsync(user);
        await userManager.SetLockoutEndDateAsync(user, null);
        return IdentityOperationResult.Success;
    }

    public async Task<IdentityOperationResult> ChangePasswordAsync(
        Guid userId,
        string currentPassword,
        string newPassword,
        CancellationToken cancellationToken)
    {
        var user = await RequireUserAsync(userId);
        return Map(await userManager.ChangePasswordAsync(user, currentPassword, newPassword));
    }

    private async Task<ApplicationUser> RequireUserAsync(Guid userId) =>
        await userManager.FindByIdAsync(userId.ToString())
        ?? throw new InvalidOperationException($"User {userId} does not exist.");

    internal static UserAccount ToAccount(ApplicationUser user) => new(
        user.Id,
        user.Email ?? string.Empty,
        user.FirstName,
        user.LastName,
        user.EmailConfirmed,
        user.Status,
        user.CreatedAtUtc,
        user.LastLoginAtUtc);

    private static string Encode(string token) => WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(token));

    private static string? Decode(string token)
    {
        try
        {
            return Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(token));
        }
        catch (FormatException)
        {
            return null;
        }
    }

    private static IdentityOperationResult InvalidToken() =>
        IdentityOperationResult.Failed(new IdentityFailure(IIdentityService.InvalidTokenCode, "Invalid token."));

    internal static IdentityOperationResult Map(IdentityResult result) =>
        result.Succeeded ? IdentityOperationResult.Success : Failed(result.Errors);

    private static IdentityOperationResult Failed(IEnumerable<IdentityError> errors) =>
        new(false, errors.Select(e => new IdentityFailure(e.Code, e.Description)).ToList());
}
