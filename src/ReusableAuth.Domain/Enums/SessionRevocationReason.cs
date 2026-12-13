namespace ReusableAuth.Domain.Enums;

public enum SessionRevocationReason
{
    /// <summary>The user signed out.</summary>
    Logout = 1,

    /// <summary>The user revoked the session from their session list.</summary>
    RevokedByUser = 2,

    /// <summary>The user changed their password; other sessions are ended.</summary>
    PasswordChanged = 3,

    /// <summary>The password was reset through the forgot-password flow; all sessions are ended.</summary>
    PasswordReset = 4,

    /// <summary>The account was disabled.</summary>
    AccountDisabled = 5,

    /// <summary>An administrator revoked the session.</summary>
    RevokedByAdministrator = 6,
}
