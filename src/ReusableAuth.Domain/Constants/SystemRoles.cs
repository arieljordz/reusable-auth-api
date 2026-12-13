namespace ReusableAuth.Domain.Constants;

/// <summary>
/// Roles that ship with the platform. They are seeded by the initial migration and flagged as system roles,
/// which protects them from deletion.
/// </summary>
public static class SystemRoles
{
    public const string SuperAdmin = "SuperAdmin";
    public const string Admin = "Admin";
    public const string Manager = "Manager";
    public const string User = "User";

    /// <summary>Role given to self-registered users. Public registration must never assign anything else.</summary>
    public const string Default = User;

    public static IReadOnlyList<string> All { get; } = [SuperAdmin, Admin, Manager, User];

    /// <summary>Roles that grant administrative access and may only be assigned by an authorized administrator.</summary>
    public static IReadOnlyList<string> Administrative { get; } = [SuperAdmin, Admin];
}
