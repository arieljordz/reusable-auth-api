using System.ComponentModel.DataAnnotations;

namespace ReusableAuth.Application.Common.Options;

/// <summary>Account flow settings, bound from the "Account" configuration section.</summary>
public sealed class AccountOptions
{
    public const string SectionName = "Account";

    /// <summary>Front-end page that receives <c>userId</c> and <c>token</c> and calls POST /api/v1/auth/verify-email.</summary>
    [Required]
    public string EmailVerificationUrl { get; set; } = string.Empty;

    /// <summary>Front-end page that receives <c>userId</c> and <c>token</c> and calls POST /api/v1/auth/reset-password.</summary>
    [Required]
    public string PasswordResetUrl { get; set; } = string.Empty;

    [Range(typeof(TimeSpan), "00:10:00", "7.00:00:00")]
    public TimeSpan EmailVerificationTokenLifetime { get; set; } = TimeSpan.FromHours(24);

    [Range(typeof(TimeSpan), "00:05:00", "1.00:00:00")]
    public TimeSpan PasswordResetTokenLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>Minimum time between two verification (or two reset) emails to the same account.</summary>
    [Range(typeof(TimeSpan), "00:00:10", "1.00:00:00")]
    public TimeSpan EmailCooldown { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Lifetime of a normal sign-in session (session cookie).</summary>
    [Range(typeof(TimeSpan), "00:05:00", "1.00:00:00")]
    public TimeSpan SessionLifetime { get; set; } = TimeSpan.FromHours(12);

    /// <summary>Lifetime of a "remember me" session (persistent cookie).</summary>
    [Range(typeof(TimeSpan), "01:00:00", "90.00:00:00")]
    public TimeSpan PersistentSessionLifetime { get; set; } = TimeSpan.FromDays(14);
}
