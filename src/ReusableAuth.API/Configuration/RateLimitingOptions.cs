using System.ComponentModel.DataAnnotations;

namespace ReusableAuth.API.Configuration;

/// <summary>Per-IP limits for anonymous account endpoints, bound from the "RateLimiting" section.</summary>
public sealed class RateLimitingOptions
{
    public const string SectionName = "RateLimiting";

    /// <summary>Register, login, verify-email, reset-password, change-password.</summary>
    public FixedWindowLimit Authentication { get; set; } = new() { PermitLimit = 10, Window = TimeSpan.FromMinutes(1) };

    /// <summary>Endpoints that send email: resend-verification, forgot-password.</summary>
    public FixedWindowLimit AccountEmail { get; set; } = new() { PermitLimit = 5, Window = TimeSpan.FromMinutes(15) };

    /// <summary>
    /// Every request, per client IP, on top of the endpoint limits above (/health excluded). Covers what has no limit of its
    /// own: the management API and the revocation, introspection, userinfo and discovery endpoints.
    /// </summary>
    public FixedWindowLimit Global { get; set; } = new() { PermitLimit = 300, Window = TimeSpan.FromMinutes(1) };

    /// <summary>The OAuth token endpoint (code exchange, refresh, client credentials). Higher: called by apps, not typed by people.</summary>
    public FixedWindowLimit Token { get; set; } = new() { PermitLimit = 60, Window = TimeSpan.FromMinutes(1) };

    public sealed class FixedWindowLimit
    {
        [Range(1, 100_000)]
        public int PermitLimit { get; set; }

        [Range(typeof(TimeSpan), "00:00:01", "1.00:00:00")]
        public TimeSpan Window { get; set; }
    }
}
