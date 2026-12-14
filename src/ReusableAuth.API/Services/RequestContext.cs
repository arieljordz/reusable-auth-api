using System.Security.Claims;
using ReusableAuth.API.Authorization;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.API.Services;

internal sealed class RequestContext(IHttpContextAccessor httpContextAccessor) : IRequestContext
{
    private HttpContext? HttpContext => httpContextAccessor.HttpContext;

    public Guid? UserId => HttpContext?.User.GetUserId();

    public Guid? SessionId =>
        HttpContext?.User is { Identity.IsAuthenticated: true } user
        && Guid.TryParse(user.FindFirstValue(AuthClaimTypes.SessionId), out var sessionId)
            ? sessionId
            : null;

    // Behind a reverse proxy this needs ForwardedHeaders configured with the proxy's address (deployment, Phase 8).
    public string? IpAddress => HttpContext?.Connection.RemoteIpAddress?.ToString();

    public string? UserAgent => HttpContext?.Request.Headers.UserAgent.ToString() is { Length: > 0 } agent ? agent : null;

    public Guid RequireUserId() => UserId ?? throw new UnauthorizedException();
}
