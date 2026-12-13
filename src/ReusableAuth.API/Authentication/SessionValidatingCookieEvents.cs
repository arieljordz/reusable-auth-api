using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.API.Authentication;

/// <summary>
/// Validates the sign-in cookie against its <see cref="Domain.Entities.UserSession"/> on every request, so logout,
/// password changes and session revocation take effect immediately rather than when the cookie expires.
/// Replaces Identity's periodic security stamp check: every stamp-changing operation revokes sessions explicitly.
/// </summary>
public sealed class SessionValidatingCookieEvents(
    ISessionRepository sessions,
    TimeProvider timeProvider,
    ILogger<SessionValidatingCookieEvents> logger) : CookieAuthenticationEvents
{
    public override async Task ValidatePrincipal(CookieValidatePrincipalContext context)
    {
        var principal = context.Principal;
        var isValid = Guid.TryParse(principal?.FindFirstValue(AuthClaimTypes.SessionId), out var sessionId)
                      & Guid.TryParse(principal?.FindFirstValue(ClaimTypes.NameIdentifier), out var userId);

        if (isValid)
        {
            var now = timeProvider.GetUtcNow();
            var session = await sessions.GetAsync(sessionId, context.HttpContext.RequestAborted);
            isValid = session is not null && session.UserId == userId && session.IsActive(now);

            if (isValid && session!.Touch(now))
            {
                await sessions.SaveChangesAsync(context.HttpContext.RequestAborted);
            }
        }

        if (!isValid)
        {
            logger.LogInformation("Rejected sign-in cookie for session {SessionId}: session missing, revoked or expired.", sessionId);
            context.RejectPrincipal();
            await context.HttpContext.SignOutAsync(IdentityConstants.ApplicationScheme);
        }
    }

    // This is an API: answer with status codes instead of redirecting to a login page.
    public override Task RedirectToLogin(RedirectContext<CookieAuthenticationOptions> context)
    {
        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        return Task.CompletedTask;
    }

    public override Task RedirectToAccessDenied(RedirectContext<CookieAuthenticationOptions> context)
    {
        context.Response.StatusCode = StatusCodes.Status403Forbidden;
        return Task.CompletedTask;
    }
}
