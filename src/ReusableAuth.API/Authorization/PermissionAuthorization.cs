using System.Collections.Concurrent;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.API.Authorization;

/// <summary>The caller must hold <see cref="Permission"/>, a <see cref="PlatformPermissions"/> name.</summary>
public sealed class PermissionRequirement(string permission) : IAuthorizationRequirement
{
    public string Permission { get; } = permission;
}

/// <summary>
/// Checks a permission against the database on every request (cached for the request only), so revoking a role or
/// permission takes effect at once, whether the caller uses the session cookie or a still-valid access token. Tokens
/// never carry platform permissions, and nothing the client sends is trusted. Client credentials tokens identify an
/// application, not a user, so they hold no platform permissions.
/// </summary>
public sealed class PermissionAuthorizationHandler(IPermissionService permissions) : AuthorizationHandler<PermissionRequirement>
{
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement)
    {
        if (context.User.GetUserId() is not { } userId)
        {
            return;
        }

        var cancellationToken = (context.Resource as HttpContext)?.RequestAborted ?? CancellationToken.None;
        var authority = await permissions.GetAuthorityAsync(userId, cancellationToken);
        if (authority.Has(requirement.Permission))
        {
            context.Succeed(requirement);
        }
    }
}

/// <summary>
/// Turns a platform permission name into a policy, so endpoints say <c>[Authorize(Policy = PlatformPermissions.RolesView)]</c>
/// without registering a policy per permission. Other names go to the default provider, so a misspelt policy still
/// throws instead of silently allowing access.
/// </summary>
public sealed class PermissionPolicyProvider(IOptions<AuthorizationOptions> options) : DefaultAuthorizationPolicyProvider(options)
{
    private readonly ConcurrentDictionary<string, AuthorizationPolicy> _policies = new(StringComparer.Ordinal);

    public override Task<AuthorizationPolicy?> GetPolicyAsync(string policyName) =>
        PlatformPermissions.IsDefined(policyName)
            ? Task.FromResult<AuthorizationPolicy?>(_policies.GetOrAdd(policyName, static name =>
                new AuthorizationPolicyBuilder()
                    .RequireAuthenticatedUser()
                    .AddRequirements(new PermissionRequirement(name))
                    .Build()))
            : base.GetPolicyAsync(policyName);
}

public static class ClaimsPrincipalExtensions
{
    /// <summary>
    /// The user id of an authenticated principal. Cookie sign-ins use the Identity claim type; bearer access tokens use
    /// the OpenID Connect "sub" claim. A client credentials token's subject is a client id, not a GUID, so it has none.
    /// </summary>
    public static Guid? GetUserId(this ClaimsPrincipal? principal)
    {
        if (principal?.Identity?.IsAuthenticated != true)
        {
            return null;
        }

        var value = principal.FindFirstValue(ClaimTypes.NameIdentifier) ?? principal.FindFirstValue(OpenIddictConstants.Claims.Subject);
        return Guid.TryParse(value, out var userId) ? userId : null;
    }
}
