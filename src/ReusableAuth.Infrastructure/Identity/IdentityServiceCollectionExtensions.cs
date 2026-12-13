using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Identity;

/// <summary>
/// ASP.NET Core Identity setup: secure defaults in code, optional overrides from the "Identity" configuration
/// section, and a startup check that rejects overrides weaker than the security floor.
/// </summary>
public static class IdentityServiceCollectionExtensions
{
    public const string SectionName = "Identity";

    /// <summary>Security floor that configuration overrides may not go below.</summary>
    public static class Minimums
    {
        public const int PasswordLength = 8;
        public const int MaxFailedAccessAttemptsCeiling = 10;
        public static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);
    }

    internal static IServiceCollection AddIdentityServices(this IServiceCollection services)
    {
        services.AddIdentityCore<ApplicationUser>(ApplyDefaults)
            .AddRoles<ApplicationRole>()
            .AddEntityFrameworkStores<ApplicationDbContext>();

        // Registered after the defaults so configuration values override them.
        services.AddOptions<IdentityOptions>()
            .BindConfiguration(SectionName)
            .Validate(MeetsSecurityFloor,
                $"Identity options are weaker than the security floor: passwords need at least {Minimums.PasswordLength} " +
                "characters with digit, lowercase, uppercase and symbol; lockout must be on for new users, after at most " +
                $"{Minimums.MaxFailedAccessAttemptsCeiling} failures, for at least {Minimums.LockoutDuration.TotalMinutes} minutes; " +
                "emails must be unique and confirmed before sign-in.")
            .ValidateOnStart();

        return services;
    }

    public static void ApplyDefaults(IdentityOptions options)
    {
        options.Password.RequiredLength = 12;
        options.Password.RequiredUniqueChars = 4;
        options.Password.RequireDigit = true;
        options.Password.RequireLowercase = true;
        options.Password.RequireUppercase = true;
        options.Password.RequireNonAlphanumeric = true;

        options.Lockout.AllowedForNewUsers = true;
        options.Lockout.MaxFailedAccessAttempts = 5;
        options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);

        options.User.RequireUniqueEmail = true;

        options.SignIn.RequireConfirmedEmail = true;
        options.SignIn.RequireConfirmedAccount = false;
        options.SignIn.RequireConfirmedPhoneNumber = false;
    }

    public static bool MeetsSecurityFloor(IdentityOptions options) =>
        options.Password.RequiredLength >= Minimums.PasswordLength
        && options.Password.RequireDigit
        && options.Password.RequireLowercase
        && options.Password.RequireUppercase
        && options.Password.RequireNonAlphanumeric
        && options.Lockout.AllowedForNewUsers
        && options.Lockout.MaxFailedAccessAttempts is > 0 and <= Minimums.MaxFailedAccessAttemptsCeiling
        && options.Lockout.DefaultLockoutTimeSpan >= Minimums.LockoutDuration
        && options.User.RequireUniqueEmail
        && options.SignIn.RequireConfirmedEmail;
}
