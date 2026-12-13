using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Options;

namespace ReusableAuth.Infrastructure.Services;

internal sealed class AccountLinkGenerator(IOptions<AccountOptions> options) : IAccountLinkGenerator
{
    public string EmailVerification(Guid userId, string token) =>
        Build(options.Value.EmailVerificationUrl, userId, token);

    public string PasswordReset(Guid userId, string token) =>
        Build(options.Value.PasswordResetUrl, userId, token);

    private static string Build(string baseUrl, Guid userId, string token) =>
        QueryHelpers.AddQueryString(baseUrl, new Dictionary<string, string?>
        {
            ["userId"] = userId.ToString("D"),
            ["token"] = token,
        });

    /// <summary>Links must be absolute HTTPS URLs; plain HTTP is accepted only for localhost.</summary>
    public static bool IsAllowedUrl(string value) =>
        Uri.TryCreate(value, UriKind.Absolute, out var uri)
        && string.IsNullOrEmpty(uri.Fragment)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback));
}
