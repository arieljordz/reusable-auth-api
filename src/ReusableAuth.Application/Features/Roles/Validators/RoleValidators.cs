using System.Text.RegularExpressions;
using FluentValidation;
using ReusableAuth.Application.Common.Validation;
using ReusableAuth.Application.Features.Roles.Commands;
using ReusableAuth.Application.Features.Roles.Queries;

namespace ReusableAuth.Application.Features.Roles.Validators;

internal static partial class RoleValidationRules
{
    public const int NameMaxLength = 64;
    public const int DescriptionMaxLength = 256;

    public static IRuleBuilderOptions<T, string> ValidRoleName<T>(this IRuleBuilder<T, string> rule) =>
        rule.NotEmpty().WithMessage("Name is required.")
            .MaximumLength(NameMaxLength).WithMessage($"Name must be at most {NameMaxLength} characters.")
            .Must(name => name is not null && NamePattern().IsMatch(name.Trim()))
            .WithMessage("Name must start with a letter and contain only letters, digits, spaces, '.', '_' and '-'.");

    public static IRuleBuilderOptions<T, string?> ValidRoleDescription<T>(this IRuleBuilder<T, string?> rule) =>
        rule.MaximumLength(DescriptionMaxLength).WithMessage($"Description must be at most {DescriptionMaxLength} characters.");

    [GeneratedRegex(@"^[A-Za-z][A-Za-z0-9 ._-]*$", RegexOptions.CultureInvariant)]
    private static partial Regex NamePattern();
}

public sealed class CreateRoleCommandValidator : AbstractValidator<CreateRoleCommand>
{
    public CreateRoleCommandValidator()
    {
        RuleFor(x => x.Name).ValidRoleName();
        RuleFor(x => x.Description).ValidRoleDescription();
    }
}

public sealed class UpdateRoleCommandValidator : AbstractValidator<UpdateRoleCommand>
{
    public UpdateRoleCommandValidator()
    {
        RuleFor(x => x.Name).ValidRoleName();
        RuleFor(x => x.Description).ValidRoleDescription();
    }
}

public sealed class AddRoleMemberCommandValidator : AbstractValidator<AddRoleMemberCommand>
{
    public AddRoleMemberCommandValidator() => RuleFor(x => x.UserId).NotEmpty().WithMessage("User id is required.");
}

public sealed class ListRolesQueryValidator : AbstractValidator<ListRolesQuery>
{
    public ListRolesQueryValidator() => this.ValidatePaging();
}

public sealed class ListRoleMembersQueryValidator : AbstractValidator<ListRoleMembersQuery>
{
    public ListRoleMembersQueryValidator() => this.ValidatePaging();
}
