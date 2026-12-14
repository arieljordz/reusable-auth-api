using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Infrastructure;
using Microsoft.AspNetCore.Authorization.Policy;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.API.Authorization;

/// <summary>
/// Records an audit event when an authenticated caller is refused an endpoint (403), then lets the default handler
/// write the response. Anonymous callers (401) are not recorded: they are routine and already in the request log.
/// </summary>
internal sealed class AuditingAuthorizationResultHandler : IAuthorizationMiddlewareResultHandler
{
    private readonly AuthorizationMiddlewareResultHandler _default = new();

    public async Task HandleAsync(
        RequestDelegate next,
        HttpContext context,
        AuthorizationPolicy policy,
        PolicyAuthorizationResult authorizeResult)
    {
        if (authorizeResult.Forbidden && context.User.Identity?.IsAuthenticated == true)
        {
            var required = authorizeResult.AuthorizationFailure?.FailedRequirements
                .OfType<PermissionRequirement>().Select(r => r.Permission)
                .Concat(authorizeResult.AuthorizationFailure.FailedRequirements
                    .OfType<RolesAuthorizationRequirement>().SelectMany(r => r.AllowedRoles))
                .ToList();

            var auditLog = context.RequestServices.GetRequiredService<IAuditLog>();
            await auditLog.RecordAsync(
                new AuditEntry(AuditEvents.AccessDenied, Succeeded: false)
                {
                    UserId = context.User.GetUserId(),
                    ClientId = context.User.FindFirst(OpenIddict.Abstractions.OpenIddictConstants.Claims.ClientId)?.Value,
                    TargetType = AuditTargets.Endpoint,
                    TargetId = $"{context.Request.Method} {context.GetEndpoint()?.DisplayName ?? context.Request.Path.Value}",
                    Details = required is { Count: > 0 }
                        ? new Dictionary<string, string?> { ["required"] = string.Join(' ', required) }
                        : null,
                },
                context.RequestAborted);
        }

        await _default.HandleAsync(next, context, policy, authorizeResult);
    }
}
