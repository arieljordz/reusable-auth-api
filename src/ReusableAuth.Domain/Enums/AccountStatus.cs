namespace ReusableAuth.Domain.Enums;

/// <summary>
/// Administrative state of a user account. Temporary lockout after failed sign-ins is separate:
/// it is handled by ASP.NET Core Identity lockout.
/// </summary>
public enum AccountStatus
{
    /// <summary>The account may sign in (subject to email verification and lockout).</summary>
    Active = 1,

    /// <summary>An administrator disabled the account; sign-in and token refresh are refused.</summary>
    Disabled = 2,
}
