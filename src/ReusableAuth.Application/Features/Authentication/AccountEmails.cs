using System.Net;
using ReusableAuth.Application.Common.Interfaces;

namespace ReusableAuth.Application.Features.Authentication;

/// <summary>Content of account emails. Every interpolated value is HTML-encoded.</summary>
internal static class AccountEmails
{
    private const string ProductName = "ReusableAuth";

    public static EmailMessage Verification(string to, string? firstName, string link, TimeSpan lifetime) =>
        Build(
            to,
            $"Verify your {ProductName} email address",
            firstName,
            "Confirm your email address to finish setting up your account.",
            "Verify email address",
            link,
            $"This link expires in {Describe(lifetime)}. If you did not create an account, you can ignore this email.");

    public static EmailMessage PasswordReset(string to, string? firstName, string link, TimeSpan lifetime) =>
        Build(
            to,
            $"Reset your {ProductName} password",
            firstName,
            "We received a request to reset your password.",
            "Reset password",
            link,
            $"This link expires in {Describe(lifetime)} and can be used once. If you did not ask for a reset, ignore this email: your password stays the same.");

    /// <summary>Sent when someone tries to register with an email that already has an account.</summary>
    public static EmailMessage AlreadyRegistered(string to, string? firstName) =>
        Build(
            to,
            $"Someone tried to register with your {ProductName} email address",
            firstName,
            "Someone tried to create an account with this email address, but you already have one.",
            null,
            null,
            "If this was you, sign in or use \"Forgot password\". If it was not you, no action is needed.");

    private static EmailMessage Build(
        string to,
        string subject,
        string? firstName,
        string intro,
        string? actionText,
        string? link,
        string footer)
    {
        var greeting = string.IsNullOrWhiteSpace(firstName) ? "Hello," : $"Hello {firstName},";

        var html =
            $"<p>{WebUtility.HtmlEncode(greeting)}</p>" +
            $"<p>{WebUtility.HtmlEncode(intro)}</p>" +
            (link is null ? string.Empty :
                $"<p><a href=\"{WebUtility.HtmlEncode(link)}\">{WebUtility.HtmlEncode(actionText)}</a></p>") +
            $"<p>{WebUtility.HtmlEncode(footer)}</p>";

        var text = string.Join(
            Environment.NewLine + Environment.NewLine,
            new[] { greeting, intro, link is null ? null : $"{actionText}: {link}", footer }.Where(p => p is not null));

        return new EmailMessage(to, subject, html, text);
    }

    private static string Describe(TimeSpan span) =>
        span.TotalHours >= 1 && span.TotalHours % 1 == 0
            ? $"{span.TotalHours:0} hour{(span.TotalHours == 1 ? string.Empty : "s")}"
            : $"{span.TotalMinutes:0} minutes";
}
