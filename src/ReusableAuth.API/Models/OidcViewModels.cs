using Microsoft.AspNetCore.Mvc.ModelBinding;
using ReusableAuth.Infrastructure.OpenIddict;

namespace ReusableAuth.API.Models;

public sealed class LoginViewModel
{
    public string? Email { get; set; }

    public string? Password { get; set; }

    public bool RememberMe { get; set; }

    public string? ReturnUrl { get; set; }

    [BindNever]
    public string? Error { get; set; }
}

/// <summary>
/// The consent page. Parameters holds the authorization request, echoed back as hidden fields when the user answers.
/// </summary>
public sealed record ConsentViewModel(
    string ApplicationName,
    IReadOnlyList<ConsentScope> Scopes,
    IReadOnlyList<KeyValuePair<string, string>> Parameters);

public sealed record LogoutViewModel(IReadOnlyList<KeyValuePair<string, string>> Parameters);
