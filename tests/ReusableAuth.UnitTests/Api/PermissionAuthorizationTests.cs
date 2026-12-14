using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.Extensions.Options;
using ReusableAuth.API.Authorization;
using ReusableAuth.API.Controllers;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.UnitTests.Api;

public sealed class PermissionAuthorizationTests
{
    private sealed class FakePermissionService(UserAuthority authority) : IPermissionService
    {
        public int Calls { get; private set; }

        public Task<UserAuthority> GetAuthorityAsync(Guid userId, CancellationToken cancellationToken)
        {
            Calls++;
            return Task.FromResult(authority);
        }

        public Task<IReadOnlyList<string>> GetClientPermissionsAsync(Guid userId, string clientId, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private static UserAuthority Holding(params string[] permissions) =>
        new(true, new HashSet<string>(StringComparer.Ordinal), permissions.ToHashSet(StringComparer.Ordinal));

    private static ClaimsPrincipal User(string claimType, string value) =>
        new(new ClaimsIdentity([new Claim(claimType, value)], authenticationType: "test"));

    private static async Task<bool> AuthorizeAsync(IPermissionService permissions, ClaimsPrincipal user, string permission)
    {
        var requirement = new PermissionRequirement(permission);
        var context = new AuthorizationHandlerContext([requirement], user, resource: null);
        await new PermissionAuthorizationHandler(permissions).HandleAsync(context);
        return context.HasSucceeded;
    }

    [Fact]
    public async Task Handler_SucceedsOnlyWhenThePermissionIsHeld()
    {
        var permissions = new FakePermissionService(Holding(PlatformPermissions.RolesView));
        var cookieUser = User(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString());
        var bearerUser = User("sub", Guid.NewGuid().ToString());

        Assert.True(await AuthorizeAsync(permissions, cookieUser, PlatformPermissions.RolesView));
        Assert.True(await AuthorizeAsync(permissions, bearerUser, PlatformPermissions.RolesView));
        Assert.False(await AuthorizeAsync(permissions, cookieUser, PlatformPermissions.RolesDelete));
    }

    [Fact]
    public async Task Handler_IgnoresAnonymousCallersAndClientTokens()
    {
        var permissions = new FakePermissionService(Holding([.. PlatformPermissions.All]));
        var anonymous = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, Guid.NewGuid().ToString())]));
        var clientToken = User("sub", "inventory-service");

        Assert.False(await AuthorizeAsync(permissions, anonymous, PlatformPermissions.UsersView));
        Assert.False(await AuthorizeAsync(permissions, clientToken, PlatformPermissions.UsersView));
        Assert.Equal(0, permissions.Calls);
    }

    [Fact]
    public async Task Handler_IgnoresPermissionClaimsSentWithTheRequest()
    {
        var permissions = new FakePermissionService(Holding());
        var user = new ClaimsPrincipal(new ClaimsIdentity(
            [new Claim("sub", Guid.NewGuid().ToString()), new Claim("permission", PlatformPermissions.UsersView)], "test"));

        Assert.False(await AuthorizeAsync(permissions, user, PlatformPermissions.UsersView));
    }

    [Fact]
    public async Task PolicyProvider_BuildsPermissionPoliciesAndDefersTheRest()
    {
        var provider = new PermissionPolicyProvider(Options.Create(new AuthorizationOptions()));

        var policy = await provider.GetPolicyAsync(PlatformPermissions.RolesAssign);

        Assert.NotNull(policy);
        Assert.Contains(policy.Requirements, r => r is PermissionRequirement { Permission: PlatformPermissions.RolesAssign });
        Assert.Contains(policy.Requirements, r => r is Microsoft.AspNetCore.Authorization.Infrastructure.DenyAnonymousAuthorizationRequirement);
        Assert.Same(policy, await provider.GetPolicyAsync(PlatformPermissions.RolesAssign));
        Assert.Null(await provider.GetPolicyAsync("Roles.Viewx"));
    }

    [Fact]
    public void EveryPolicyOnAController_IsAPlatformPermission()
    {
        var policies = typeof(ApiControllerBase).Assembly.GetTypes()
            .Where(t => typeof(ControllerBase).IsAssignableFrom(t))
            .SelectMany(t => t.GetMethods().Cast<MemberInfo>().Prepend(t))
            .SelectMany(m => m.GetCustomAttributes<AuthorizeAttribute>())
            .Select(a => a.Policy)
            .OfType<string>()
            .Distinct()
            .ToList();

        Assert.NotEmpty(policies);
        Assert.All(policies, policy => Assert.True(PlatformPermissions.IsDefined(policy), policy));
    }

    [Theory]
    [InlineData(typeof(RolesController))]
    [InlineData(typeof(PermissionsController))]
    [InlineData(typeof(ClientsController))]
    [InlineData(typeof(AuditLogsController))]
    public void EveryManagementAction_RequiresAPermission(Type controller)
    {
        var actions = controller.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
            .Where(m => m.GetCustomAttributes<HttpMethodAttribute>().Any());

        Assert.All(actions, action =>
            Assert.Contains(action.GetCustomAttributes<AuthorizeAttribute>(), a => a.Policy is not null));
    }
}
