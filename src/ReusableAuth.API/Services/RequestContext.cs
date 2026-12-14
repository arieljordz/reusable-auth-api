using System.Security.Claims;
using OpenIddict.Abstractions;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.API.Services;

internal sealed class RequestContext(IHttpContextAccessor httpContextAccessor) : IRequestContext
{
    private HttpContext? HttpContext => httpContextAccessor.HttpContext;

    // Cookie sign-ins use the Identity claim type; bearer access tokens use the OpenID Connect "sub" claim. A client
    // credentials token's subject is a client id, not a GUID, so it has no user id.
    public Guid? UserId => ParseGuid(ClaimTypes.NameIdentifier) ?? ParseGuid(OpenIddictConstants.Claims.Subject);

    public Guid? SessionId => ParseGuid(AuthClaimTypes.SessionId);

    // Behind a reverse proxy this needs ForwardedHeaders configured with the proxy's address (deployment, Phase 8).
    public string? IpAddress => HttpContext?.Connection.RemoteIpAddress?.ToString();

    public string? UserAgent => HttpContext?.Request.Headers.UserAgent.ToString() is { Length: > 0 } agent ? agent : null;

    public Guid RequireUserId() => UserId ?? throw new UnauthorizedException();

    private Guid? ParseGuid(string claimType)
    {
        var user = HttpContext?.User;
        if (user?.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        return Guid.TryParse(user.FindFirstValue(claimType), out var value) ? value : null;
    }
}
