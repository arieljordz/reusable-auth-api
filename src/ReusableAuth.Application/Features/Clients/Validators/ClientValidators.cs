using FluentValidation;
using ReusableAuth.Application.Common.Validation;
using ReusableAuth.Application.Features.Clients.Commands;
using ReusableAuth.Application.Features.Clients.Queries;

namespace ReusableAuth.Application.Features.Clients.Validators;

/// <summary>
/// Shape and size limits. The protocol rules (which grant types, scopes and redirect URIs fit together) are the
/// authorization server's and run in the handlers through <c>IClientService.Validate</c>.
/// </summary>
internal static class ClientValidationRules
{
    public const int ClientIdMaxLength = 100;
    public const int DisplayNameMaxLength = 200;
    public const int UriMaxLength = 2000;
    public const int MaxUris = 20;
    public const int MaxScopes = 20;
    public const int ScopeMaxLength = 100;

    public static void ValidateSettings<T>(this AbstractValidator<T> validator)
        where T : IClientSettingsRequest
    {
        validator.RuleFor(x => x.ClientId).NotEmpty().WithMessage("Client id is required.")
            .MaximumLength(ClientIdMaxLength).WithMessage($"Client id must be at most {ClientIdMaxLength} characters.");
        validator.RuleFor(x => x.DisplayName).MaximumLength(DisplayNameMaxLength)
            .WithMessage($"Display name must be at most {DisplayNameMaxLength} characters.");
        validator.RuleFor(x => x.ConsentType).IsInEnum().WithMessage("Consent type must be Explicit, Implicit or External.");

        validator.RuleFor(x => x.GrantTypes).NotEmpty().WithMessage("At least one grant type is required.");
        validator.RuleForEach(x => x.GrantTypes).IsInEnum()
            .WithMessage("Grant types must be AuthorizationCode, RefreshToken or ClientCredentials.");

        validator.RuleFor(x => x.RedirectUris).Must(uris => uris is null || uris.Count <= MaxUris)
            .WithMessage($"At most {MaxUris} redirect URIs are allowed.");
        validator.RuleForEach(x => x.RedirectUris).NotEmpty().WithMessage("Redirect URIs cannot be empty.")
            .MaximumLength(UriMaxLength).WithMessage($"Redirect URIs must be at most {UriMaxLength} characters.");

        validator.RuleFor(x => x.PostLogoutRedirectUris).Must(uris => uris is null || uris.Count <= MaxUris)
            .WithMessage($"At most {MaxUris} post-logout redirect URIs are allowed.");
        validator.RuleForEach(x => x.PostLogoutRedirectUris).NotEmpty().WithMessage("Post-logout redirect URIs cannot be empty.")
            .MaximumLength(UriMaxLength).WithMessage($"Post-logout redirect URIs must be at most {UriMaxLength} characters.");

        validator.RuleFor(x => x.Scopes).Must(scopes => scopes is null || scopes.Count <= MaxScopes)
            .WithMessage($"At most {MaxScopes} scopes are allowed.");
        validator.RuleForEach(x => x.Scopes).NotEmpty().WithMessage("Scopes cannot be empty.")
            .MaximumLength(ScopeMaxLength).WithMessage($"Scopes must be at most {ScopeMaxLength} characters.");
    }
}

public sealed class CreateClientCommandValidator : AbstractValidator<CreateClientCommand>
{
    public CreateClientCommandValidator()
    {
        this.ValidateSettings();
        RuleFor(x => x.ClientType).IsInEnum().WithMessage("Client type must be Public or Confidential.");
    }
}

public sealed class UpdateClientCommandValidator : AbstractValidator<UpdateClientCommand>
{
    public UpdateClientCommandValidator() => this.ValidateSettings();
}

public sealed class SetClientStatusCommandValidator : AbstractValidator<SetClientStatusCommand>
{
    public SetClientStatusCommandValidator() =>
        RuleFor(x => x.Status).IsInEnum().WithMessage("Status must be Active or Disabled.");
}

public sealed class ListClientsQueryValidator : AbstractValidator<ListClientsQuery>
{
    public ListClientsQueryValidator() => this.ValidatePaging();
}
