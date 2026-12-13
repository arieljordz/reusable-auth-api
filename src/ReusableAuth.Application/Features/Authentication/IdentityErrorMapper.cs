using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.Application.Features.Authentication;

internal static class IdentityErrorMapper
{
    /// <summary>Maps Identity failures to field errors: password rule failures go to <paramref name="passwordField"/>.</summary>
    public static List<ApiError> ToApiErrors(IEnumerable<IdentityFailure> errors, string passwordField) =>
        errors.Select(error => new ApiError(FieldFor(error.Code, passwordField), error.Description)).ToList();

    private static string? FieldFor(string code, string passwordField) => code switch
    {
        _ when code.StartsWith("Password", StringComparison.Ordinal) => passwordField,
        "InvalidEmail" or "InvalidUserName" or "DuplicateEmail" or "DuplicateUserName" => "email",
        _ => null,
    };
}
