using ReusableAuth.Domain.Common;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Domain.Entities;

/// <summary>
/// A signed-in session of a user at the identity provider. The session id travels in the authentication cookie
/// ("sid" claim) and every request checks that the session is still active, so revocation takes effect immediately.
/// </summary>
public sealed class UserSession : Entity<Guid>, IAuditableEntity
{
    /// <summary>How often <see cref="LastSeenAtUtc"/> is refreshed, to avoid a database write on every request.</summary>
    public static readonly TimeSpan ActivityRefreshInterval = TimeSpan.FromMinutes(5);

    public const int IpAddressMaxLength = 45;
    public const int UserAgentMaxLength = 512;
    public const int ClientIdMaxLength = 100;

    private UserSession()
    {
    }

    public Guid UserId { get; private set; }

    public bool IsPersistent { get; private set; }

    public DateTimeOffset ExpiresAtUtc { get; private set; }

    public DateTimeOffset LastSeenAtUtc { get; private set; }

    public DateTimeOffset? RevokedAtUtc { get; private set; }

    public SessionRevocationReason? RevocationReason { get; private set; }

    public string? IpAddress { get; private set; }

    public string? UserAgent { get; private set; }

    /// <summary>OAuth client the session was started for, when known (from Phase 4).</summary>
    public string? ClientId { get; private set; }

    public DateTimeOffset CreatedAtUtc { get; set; }

    public DateTimeOffset? UpdatedAtUtc { get; set; }

    public static UserSession Start(
        Guid userId,
        DateTimeOffset nowUtc,
        TimeSpan lifetime,
        bool isPersistent,
        string? ipAddress,
        string? userAgent,
        string? clientId = null)
    {
        if (userId == Guid.Empty)
        {
            throw new ArgumentException("A session needs a user.", nameof(userId));
        }

        if (lifetime <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(lifetime), "Session lifetime must be positive.");
        }

        return new UserSession
        {
            Id = Guid.NewGuid(),
            UserId = userId,
            IsPersistent = isPersistent,
            CreatedAtUtc = nowUtc,
            LastSeenAtUtc = nowUtc,
            ExpiresAtUtc = nowUtc.Add(lifetime),
            IpAddress = Truncate(ipAddress, IpAddressMaxLength),
            UserAgent = Truncate(userAgent, UserAgentMaxLength),
            ClientId = Truncate(clientId, ClientIdMaxLength),
        };
    }

    public bool IsRevoked => RevokedAtUtc is not null;

    public bool IsActive(DateTimeOffset nowUtc) => !IsRevoked && nowUtc < ExpiresAtUtc;

    /// <summary>Ends the session. Revoking an already revoked session keeps the original time and reason.</summary>
    public void Revoke(SessionRevocationReason reason, DateTimeOffset nowUtc)
    {
        if (IsRevoked)
        {
            return;
        }

        RevokedAtUtc = nowUtc;
        RevocationReason = reason;
    }

    /// <summary>Records activity. Returns true when the stored value changed and should be saved.</summary>
    public bool Touch(DateTimeOffset nowUtc)
    {
        if (!IsActive(nowUtc) || nowUtc - LastSeenAtUtc < ActivityRefreshInterval)
        {
            return false;
        }

        LastSeenAtUtc = nowUtc;
        return true;
    }

    private static string? Truncate(string? value, int maxLength) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Length <= maxLength ? value : value[..maxLength];
}
