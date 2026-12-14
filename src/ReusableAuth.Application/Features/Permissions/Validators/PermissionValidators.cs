using FluentValidation;
using ReusableAuth.Application.Common.Validation;
using ReusableAuth.Application.Features.Permissions.Commands;
using ReusableAuth.Application.Features.Permissions.Queries;
using ReusableAuth.Domain.Entities;

namespace ReusableAuth.Application.Features.Permissions.Validators;

internal static class PermissionValidationRules
{
    public const string NameMessage =
        "Name must be dot-separated segments that start with a letter, such as \"Products.View\" (letters, digits, '_' and '-'; at most 128 characters).";

    public static IRuleBuilderOptions<T, string> ValidPermissionName<T>(this IRuleBuilder<T, string> rule) =>
        rule.NotEmpty().WithMessage("Name is required.")
            .Must(Permission.IsValidName).WithMessage(NameMessage);

    public static IRuleBuilderOptions<T, string?> ValidDescription<T>(this IRuleBuilder<T, string?> rule) =>
        rule.MaximumLength(Permission.DescriptionMaxLength)
            .WithMessage($"Description must be at most {Permission.DescriptionMaxLength} characters.");
}

public sealed class CreatePermissionCommandValidator : AbstractValidator<CreatePermissionCommand>
{
    public CreatePermissionCommandValidator()
    {
        RuleFor(x => x.ClientId).NotEmpty().WithMessage("Client id is required.")
            .MaximumLength(Permission.ClientIdMaxLength).WithMessage($"Client id must be at most {Permission.ClientIdMaxLength} characters.");
        RuleFor(x => x.Name).ValidPermissionName();
        RuleFor(x => x.Description).ValidDescription();
    }
}

public sealed class UpdatePermissionCommandValidator : AbstractValidator<UpdatePermissionCommand>
{
    public UpdatePermissionCommandValidator()
    {
        RuleFor(x => x.Name).ValidPermissionName();
        RuleFor(x => x.Description).ValidDescription();
    }
}

public sealed class ListPermissionsQueryValidator : AbstractValidator<ListPermissionsQuery>
{
    public ListPermissionsQueryValidator()
    {
        this.ValidatePaging();
        RuleFor(x => x.ClientId).MaximumLength(Permission.ClientIdMaxLength)
            .WithMessage($"Client id must be at most {Permission.ClientIdMaxLength} characters.");
        RuleFor(x => x.Platform).Must(platform => platform != true).When(x => x.ClientId is not null)
            .WithMessage("Platform permissions do not belong to a client; use either clientId or platform=true.");
    }
}
