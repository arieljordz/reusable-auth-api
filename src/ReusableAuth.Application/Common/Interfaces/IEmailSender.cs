namespace ReusableAuth.Application.Common.Interfaces;

public sealed record EmailMessage(string To, string Subject, string HtmlBody, string TextBody);

public interface IEmailSender
{
    Task SendAsync(EmailMessage message, CancellationToken cancellationToken);
}

/// <summary>Builds the links placed in account emails, pointing at the configured front-end pages.</summary>
public interface IAccountLinkGenerator
{
    string EmailVerification(Guid userId, string token);

    string PasswordReset(Guid userId, string token);
}

/// <summary>
/// Allows an action at most once per period for a key (for example, one verification email per account every two minutes).
/// </summary>
public interface IActionThrottle
{
    /// <summary>Returns true and starts the period if the key is free; false if it was used within the period.</summary>
    Task<bool> TryAcquireAsync(string key, TimeSpan period, CancellationToken cancellationToken);
}
