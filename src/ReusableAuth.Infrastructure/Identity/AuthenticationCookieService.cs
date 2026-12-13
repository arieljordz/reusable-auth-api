using System.Globalization;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Entities;

namespace ReusableAuth.Infrastructure.Identity;

internal sealed class AuthenticationCookieService(SignInManager<ApplicationUser> signInManager) : IAuthenticationCookieService
{
    public async Task SignInAsync(Guid userId, UserSession session, CancellationToken cancellationToken)
    {
        var user = await signInManager.UserManager.FindByIdAsync(userId.ToString())
            ?? throw new InvalidOperationException($"User {userId} does not exist.");

        // The cookie ends exactly when the session does; it is never silently extended.
        var properties = new AuthenticationProperties
        {
            IsPersistent = session.IsPersistent,
            IssuedUtc = session.CreatedAtUtc,
            ExpiresUtc = session.ExpiresAtUtc,
            AllowRefresh = false,
        };

        Claim[] sessionClaims = [new(AuthClaimTypes.SessionId, session.Id.ToString("D", CultureInfo.InvariantCulture))];
        await signInManager.SignInWithClaimsAsync(user, properties, sessionClaims);
    }

    public Task SignOutAsync(CancellationToken cancellationToken) => signInManager.SignOutAsync();
}
