namespace ReusableAuth.Domain.Constants;

/// <summary>
/// Audit event types: "area.action", lowercase. Stable strings, because they are stored and filtered on; add new ones
/// rather than renaming existing ones.
/// </summary>
public static class AuditEvents
{
    // Signing in to the identity provider and managing one's own account.
    public const string LoginSucceeded = "auth.login_succeeded";

    /// <summary>Wrong password, unknown email, unverified or disabled account. The reason is in the details.</summary>
    public const string LoginFailed = "auth.login_failed";

    /// <summary>Too many failed passwords: the account is now temporarily locked.</summary>
    public const string AccountLockedOut = "auth.account_locked_out";

    public const string Logout = "auth.logout";
    public const string Registered = "auth.registered";
    public const string EmailVerified = "auth.email_verified";
    public const string PasswordResetRequested = "auth.password_reset_requested";
    public const string PasswordReset = "auth.password_reset";
    public const string PasswordChanged = "auth.password_changed";
    public const string SessionRevoked = "auth.session_revoked";

    // OpenID Connect.

    /// <summary>A signed-in user was issued an authorization code for a client application.</summary>
    public const string ClientSignIn = "oidc.client_sign_in";

    public const string ConsentGranted = "oidc.consent_granted";
    public const string ConsentDenied = "oidc.consent_denied";

    /// <summary>A confidential client obtained a token with its own credentials.</summary>
    public const string ClientCredentialsIssued = "oidc.client_credentials_issued";

    /// <summary>
    /// A refresh token or authorization code was presented again after use: treated as theft, the whole token chain is
    /// revoked. The token type is in the details.
    /// </summary>
    public const string TokenReuse = "oidc.token_reuse";

    // Authorization.

    /// <summary>An authenticated user called an endpoint without the permission it requires.</summary>
    public const string AccessDenied = "authz.access_denied";

    /// <summary>A permitted operation was refused by the escalation rules (administrative roles, unheld permissions).</summary>
    public const string EscalationDenied = "authz.escalation_denied";

    // Administration.
    public const string RoleCreated = "role.created";
    public const string RoleUpdated = "role.updated";
    public const string RoleDeleted = "role.deleted";
    public const string RoleMemberAdded = "role.member_added";
    public const string RoleMemberRemoved = "role.member_removed";
    public const string PermissionCreated = "permission.created";
    public const string PermissionUpdated = "permission.updated";
    public const string PermissionGranted = "permission.granted";
    public const string PermissionRevoked = "permission.revoked";
    public const string ClientCreated = "client.created";
    public const string ClientUpdated = "client.updated";
    public const string ClientStatusChanged = "client.status_changed";
    public const string ClientSecretRotated = "client.secret_rotated";
    public const string ClientDeleted = "client.deleted";
    public const string SuperAdminBootstrapped = "admin.superadmin_bootstrapped";
}
