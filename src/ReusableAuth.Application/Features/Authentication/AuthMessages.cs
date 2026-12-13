namespace ReusableAuth.Application.Features.Authentication;

/// <summary>
/// Client-facing messages. Messages for register, resend and forgot-password are identical whether or not the account
/// exists, so responses cannot be used to discover registered emails.
/// </summary>
public static class AuthMessages
{
    public const string RegistrationAccepted =
        "Registration received. If the email address can be used, a verification email has been sent.";

    public const string VerificationEmailRequested =
        "If an unverified account exists for this email address, a verification email has been sent.";

    public const string PasswordResetRequested =
        "If a verified account exists for this email address, a password reset email has been sent.";

    public const string InvalidCredentials = "Invalid email or password.";
    public const string EmailNotVerified = "The email address has not been verified.";
    public const string AccountDisabled = "This account is disabled.";

    public const string LoggedIn = "Signed in successfully.";
    public const string EmailVerified = "Email address verified.";
    public const string InvalidVerificationLink = "The verification link is invalid or has expired.";
    public const string PasswordReset = "Password has been reset. Sign in with the new password.";
    public const string InvalidResetLink = "The password reset link is invalid or has expired.";
    public const string PasswordChanged = "Password changed. Other sessions have been signed out.";
    public const string CurrentPasswordIncorrect = "The current password is incorrect.";
}
