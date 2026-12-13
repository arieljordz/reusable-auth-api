using ReusableAuth.Domain.Entities;

namespace ReusableAuth.Application.Common.Interfaces;

/// <summary>Issues and clears the identity provider's own sign-in cookie for the current HTTP request.</summary>
public interface IAuthenticationCookieService
{
    /// <summary>Signs the user in, binding the cookie to <paramref name="session"/> and its expiry.</summary>
    Task SignInAsync(Guid userId, UserSession session, CancellationToken cancellationToken);

    Task SignOutAsync(CancellationToken cancellationToken);
}
