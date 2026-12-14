using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using ReusableAuth.API.Authorization;
using OpenIddict.Validation.AspNetCore;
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

    public const string AntiforgeryCookieName = "__Host-ReusableAuth.Antiforgery";

    /// <summary>Default scheme: a bearer access token when the request has one, otherwise the session cookie.</summary>
    public const string CookieOrBearerScheme = "CookieOrBearer";

    public static IServiceCollection AddApiAuthentication(this IServiceCollection services)
    {
        services.AddHttpContextAccessor();
        services.AddScoped<IRequestContext, RequestContext>();

        services.AddAuthentication(CookieOrBearerScheme)
            .AddPolicyScheme(CookieOrBearerScheme, "Session cookie or bearer token", options =>
                options.ForwardDefaultSelector = context =>
                    context.Request.Headers.Authorization.ToString().StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)
                        ? OpenIddictValidationAspNetCoreDefaults.AuthenticationScheme
                        : IdentityConstants.ApplicationScheme)
            .AddIdentityCookies();

        services.AddScoped<SessionValidatingCookieEvents>();
        services.ConfigureApplicationCookie(options =>
        {
            options.Cookie.Name = SessionCookieName;
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            // Lax (not Strict) so the cookie is sent when a client application navigates the browser to /connect/authorize.
            options.Cookie.SameSite = SameSiteMode.Lax;
            options.Cookie.Path = "/";
            // Each sign-in sets its own expiry from the session; the cookie is never extended.
            options.SlidingExpiration = false;
            options.EventsType = typeof(SessionValidatingCookieEvents);
        });

        // Protects the HTML forms (login, consent, logout).
        services.AddAntiforgery(options =>
        {
            options.Cookie.Name = AntiforgeryCookieName;
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
        });

        // Secure by default: Program.cs applies RequireAuthorization() to every controller endpoint, so each one needs a
        // signed-in user unless it opts out with [AllowAnonymous]. (A FallbackPolicy would also turn 404s for unknown
        // routes into 401s, because it applies to requests that match no endpoint.)
        services.AddAuthorization();

        // [Authorize(Policy = PlatformPermissions.X)] checks the permission against the database on each request.
        services.AddSingleton<IAuthorizationPolicyProvider, PermissionPolicyProvider>();
        services.AddScoped<IAuthorizationHandler, PermissionAuthorizationHandler>();
        services.AddSingleton<IAuthorizationMiddlewareResultHandler, AuditingAuthorizationResultHandler>();

        return services;
    }
}
