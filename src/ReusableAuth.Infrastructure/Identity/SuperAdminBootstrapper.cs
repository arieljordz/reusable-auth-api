using System.ComponentModel.DataAnnotations;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Identity;

/// <summary>
/// Settings for creating the first administrator (section "Bootstrap"). The account registers and verifies its email
/// like anyone else; no password is ever placed in configuration.
/// </summary>
public sealed class BootstrapOptions
{
    public const string SectionName = "Bootstrap";

    /// <summary>
    /// Email of an existing, verified, active account to make SuperAdmin at startup, only while no SuperAdmin exists.
    /// Remove the setting once the platform has an administrator.
    /// </summary>
    public string? SuperAdminEmail { get; set; }

    public bool IsValid() =>
        string.IsNullOrEmpty(SuperAdminEmail) || new EmailAddressAttribute().IsValid(SuperAdminEmail);
}

public enum BootstrapOutcome
{
    Assigned,
    SuperAdminExists,
    UserNotFound,

    /// <summary>The account exists but is not verified or not active.</summary>
    UserNotEligible,
}

/// <summary>Gives the platform its first SuperAdmin. Does nothing once any SuperAdmin exists.</summary>
public sealed class SuperAdminBootstrapper(
    UserManager<ApplicationUser> userManager,
    ApplicationDbContext dbContext,
    IAuditLog auditLog,
    ILogger<SuperAdminBootstrapper> logger)
{
    public async Task<BootstrapOutcome> RunAsync(string email, CancellationToken cancellationToken)
    {
        var superAdminExists = await dbContext.UserRoles.AnyAsync(
            ur => dbContext.Roles.Any(r => r.Id == ur.RoleId && r.Name == SystemRoles.SuperAdmin), cancellationToken);
        if (superAdminExists)
        {
            logger.LogInformation("Bootstrap:SuperAdminEmail is set but a SuperAdmin already exists; nothing to do. Remove the setting.");
            return BootstrapOutcome.SuperAdminExists;
        }

        var user = await userManager.FindByEmailAsync(email);
        if (user is null)
        {
            logger.LogWarning("Bootstrap:SuperAdminEmail does not match any account. Register and verify that account, then restart.");
            return BootstrapOutcome.UserNotFound;
        }

        if (!user.EmailConfirmed || user.Status != AccountStatus.Active)
        {
            logger.LogWarning("The Bootstrap:SuperAdminEmail account {UserId} must be verified and active before it can become SuperAdmin.", user.Id);
            return BootstrapOutcome.UserNotEligible;
        }

        var result = await userManager.AddToRoleAsync(user, SystemRoles.SuperAdmin);
        if (!result.Succeeded)
        {
            throw new InvalidOperationException(
                $"Assigning the SuperAdmin role failed: {string.Join(", ", result.Errors.Select(e => e.Code))}");
        }

        logger.LogWarning("User {UserId} was made SuperAdmin from Bootstrap:SuperAdminEmail. Remove the setting now.", user.Id);
        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.SuperAdminBootstrapped)
            {
                UserId = user.Id,
                Details = new Dictionary<string, string?> { ["source"] = "Bootstrap:SuperAdminEmail" },
            },
            cancellationToken);
        return BootstrapOutcome.Assigned;
    }
}
