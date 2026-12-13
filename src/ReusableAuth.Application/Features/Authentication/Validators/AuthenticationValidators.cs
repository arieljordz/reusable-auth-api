using FluentValidation;
using ReusableAuth.Application.Features.Authentication.Commands;

namespace ReusableAuth.Application.Features.Authentication.Validators;

public sealed class RegisterCommandValidator : AbstractValidator<RegisterCommand>
{
    public RegisterCommandValidator()
    {
        RuleFor(x => x.Email).ValidEmail();
        RuleFor(x => x.Password).ValidPasswordInput("Password");
        RuleFor(x => x.FirstName).MaximumLength(AuthValidationRules.NameMaxLength)
            .WithMessage($"First name must be at most {AuthValidationRules.NameMaxLength} characters.");
        RuleFor(x => x.LastName).MaximumLength(AuthValidationRules.NameMaxLength)
            .WithMessage($"Last name must be at most {AuthValidationRules.NameMaxLength} characters.");
    }
}

public sealed class LoginCommandValidator : AbstractValidator<LoginCommand>
{
    public LoginCommandValidator()
    {
        RuleFor(x => x.Email).ValidEmail();
        RuleFor(x => x.Password).ValidPasswordInput("Password");
    }
}

public sealed class VerifyEmailCommandValidator : AbstractValidator<VerifyEmailCommand>
{
    public VerifyEmailCommandValidator()
    {
        RuleFor(x => x.UserId).NotEmpty().WithMessage("User id is required.");
        RuleFor(x => x.Token).ValidToken();
    }
}

public sealed class ResendVerificationCommandValidator : AbstractValidator<ResendVerificationCommand>
{
    public ResendVerificationCommandValidator() => RuleFor(x => x.Email).ValidEmail();
}

public sealed class ForgotPasswordCommandValidator : AbstractValidator<ForgotPasswordCommand>
{
    public ForgotPasswordCommandValidator() => RuleFor(x => x.Email).ValidEmail();
}

public sealed class ResetPasswordCommandValidator : AbstractValidator<ResetPasswordCommand>
{
    public ResetPasswordCommandValidator()
    {
        RuleFor(x => x.UserId).NotEmpty().WithMessage("User id is required.");
        RuleFor(x => x.Token).ValidToken();
        RuleFor(x => x.NewPassword).ValidPasswordInput("New password");
    }
}

public sealed class ChangePasswordCommandValidator : AbstractValidator<ChangePasswordCommand>
{
    public ChangePasswordCommandValidator()
    {
        RuleFor(x => x.CurrentPassword).ValidPasswordInput("Current password");
        RuleFor(x => x.NewPassword).ValidPasswordInput("New password")
            .NotEqual(x => x.CurrentPassword).WithMessage("The new password must be different from the current password.");
    }
}
