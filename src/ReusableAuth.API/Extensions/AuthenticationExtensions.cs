using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using ReusableAuth.API.Authentication;
using ReusableAuth.API.Services;
using ReusableAuth.Application.Common.Interfaces;

namespace ReusableAuth.API.Extensions;

public static class AuthenticationExtensions
{
    /// <summary>
    /// The "__Host-" prefix makes browsers require Secure, Path=/ and no Domain, so subdomains cannot set or read it.
    /// </summary>
    public const string SessionCookieName = "__Host-ReusableAuth.Session";

    public static IServiceCollection AddApiAuthentication(this IServiceCollection services)
    {
        services.AddHttpContextAccessor();
        services.AddScoped<IRequestContext, RequestContext>();

        services.AddAuthentication(IdentityConstants.ApplicationScheme)
            .AddIdentityCookies();

        services.AddScoped<SessionValidatingCookieEvents>();
        services.ConfigureApplicationCookie(options =>
        {
            options.Cookie.Name = SessionCookieName;
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            // Lax (not Strict) so the cookie is sent on the top-level redirect back to /connect/authorize in Phase 4.
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.Cookie.Path = "/";
            // Each sign-in sets its own expiry from the session; the cookie is never extended.
            options.SlidingExpiration = false;
            options.EventsType = typeof(SessionValidatingCookieEvents);
        });

        // Secure by default: Program.cs applies RequireAuthorization() to every controller endpoint, so each one needs a
        // signed-in user unless it opts out with [AllowAnonymous]. (A FallbackPolicy would also turn 404s for unknown
        // routes into 401s, because it applies to requests that match no endpoint.)
        services.AddAuthorization();

        return services;
    }
}
