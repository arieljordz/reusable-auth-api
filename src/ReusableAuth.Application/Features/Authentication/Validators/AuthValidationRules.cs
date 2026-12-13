using FluentValidation;

namespace ReusableAuth.Application.Features.Authentication.Validators;

/// <summary>
/// Shape checks only. The password policy itself (length, character classes) is enforced by ASP.NET Core Identity
/// so there is a single source of truth.
/// </summary>
internal static class AuthValidationRules
{
    public const int EmailMaxLength = 256;
    public const int PasswordMaxLength = 128;
    public const int NameMaxLength = 100;

    public static IRuleBuilderOptions<T, string> ValidEmail<T>(this IRuleBuilder<T, string> rule) =>
        rule.NotEmpty().WithMessage("Email is required.")
            .MaximumLength(EmailMaxLength).WithMessage($"Email must be at most {EmailMaxLength} characters.")
            .EmailAddress().WithMessage("A valid email address is required.");

    public static IRuleBuilderOptions<T, string> ValidPasswordInput<T>(this IRuleBuilder<T, string> rule, string label) =>
        rule.NotEmpty().WithMessage($"{label} is required.")
            .MaximumLength(PasswordMaxLength).WithMessage($"{label} must be at most {PasswordMaxLength} characters.");

    public static IRuleBuilderOptions<T, string> ValidToken<T>(this IRuleBuilder<T, string> rule) =>
        rule.NotEmpty().WithMessage("Token is required.")
            .MaximumLength(2048).WithMessage("Token is too long.");
}
