using System.Net;
using ReusableAuth.Application.Common.Authorization;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Permissions;
using ReusableAuth.Application.Features.Permissions.DTOs;
using ReusableAuth.Application.Features.Roles.DTOs;
using ReusableAuth.Application.Features.Users.DTOs;
using ReusableAuth.Application.Features.Users.Queries;
using ReusableAuth.Domain.Constants;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Authorization;

[Collection(ApiCollection.Name)]
public sealed class PermissionManagementTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task PlatformPermissions_AreSeededAndReadOnly()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;

        var page = (await (await admin.GetAsync("/api/v1/permissions?platform=true&pageSize=100", Ct))
            .ReadApiAsync<PagedResult<PermissionDto>>()).Data!;

        Assert.Equal(PlatformPermissions.All.Order(), page.Items.Select(p => p.Name).Order());
        Assert.All(page.Items, p => Assert.True(p.IsPlatform));

        var update = await admin.PutAsync($"/api/v1/permissions/{page.Items[0].Id}", new { name = "Users.Everything" });
        Assert.Equal(HttpStatusCode.Conflict, update.StatusCode);
        Assert.Equal(PermissionMessages.PlatformPermissionReadOnly, (await update.ReadApiAsync<object>()).Message);

        // The Admin role is seeded with all of them.
        var adminRole = (await (await admin.GetAsync($"/api/v1/roles/{await factory.RoleIdAsync(SystemRoles.Admin)}", Ct))
            .ReadApiAsync<RoleDetailsDto>()).Data!;
        Assert.Equal(PlatformPermissions.All.Order(), adminRole.Permissions.Where(p => p.IsPlatform).Select(p => p.Name).Order());
    }

    [Fact]
    public async Task ApplicationPermissions_AreCreatedUpdatedAndListedPerClient()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;
        var name = $"{AdminApi.UniqueName("Products")}.View";

        var created = await admin.PostAsync("/api/v1/permissions", new { clientId = TestClients.Spa, name, description = "See products" });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var permission = (await created.ReadApiAsync<PermissionDto>()).Data!;
        Assert.Equal(TestClients.Spa, permission.ClientId);
        Assert.False(permission.IsPlatform);

        // Unique per application, ignoring case; the same name is fine for another application.
        Assert.Equal(HttpStatusCode.Conflict,
            (await admin.PostAsync("/api/v1/permissions", new { clientId = TestClients.Spa, name = name.ToLowerInvariant() })).StatusCode);
        Assert.Equal(HttpStatusCode.Created,
            (await admin.PostAsync("/api/v1/permissions", new { clientId = TestClients.Consent, name })).StatusCode);

        var renamed = await admin.PutAsync($"/api/v1/permissions/{permission.Id}", new { name = name + ".All", description = "Changed" });
        Assert.Equal(HttpStatusCode.OK, renamed.StatusCode);
        Assert.Equal(name + ".All", (await renamed.ReadApiAsync<PermissionDto>()).Data!.Name);

        var spaOnly = (await (await admin.GetAsync($"/api/v1/permissions?clientId={TestClients.Spa}&pageSize=100", Ct))
            .ReadApiAsync<PagedResult<PermissionDto>>()).Data!;
        Assert.All(spaOnly.Items, p => Assert.Equal(TestClients.Spa, p.ClientId));
        Assert.Contains(spaOnly.Items, p => p.Id == permission.Id);
    }

    [Theory]
    [InlineData("test-spa", "NoDot")]
    [InlineData("test-spa", ".Leading")]
    [InlineData("test-spa", "Products.View!")]
    [InlineData("", "Products.View")]
    public async Task CreatePermission_RejectsInvalidInput(string clientId, string name)
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsync("/api/v1/permissions", new { clientId, name })).StatusCode);
    }

    [Fact]
    public async Task CreatePermission_ForUnknownClient_Returns400()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;

        var response = await admin.PostAsync("/api/v1/permissions", new { clientId = "no-such-app", name = "Products.View" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var error = Assert.Single((await response.ReadApiAsync<object>()).Errors!);
        Assert.Equal("clientId", error.Field);
        Assert.Equal(PermissionMessages.UnknownClient, error.Message);
    }

    [Fact]
    public async Task DirectGrants_ApplyOnTheNextRequestAndShowOnTheUser()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanupAdmin = admin;
        var (user, userId) = await factory.SignedInWithRolesAsync();
        using var cleanupUser = user;
        var rolesView = await factory.PlatformPermissionIdAsync(PlatformPermissions.RolesView);
        var appPermission = await admin.CreatePermissionAsync(TestClients.Spa);

        Assert.Equal(HttpStatusCode.Forbidden, (await user.GetAsync("/api/v1/roles", Ct)).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await admin.PostAsync($"/api/v1/users/{userId}/permissions", new { permissionId = rolesView })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.PostAsync($"/api/v1/users/{userId}/permissions", new { permissionId = appPermission.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await user.GetAsync("/api/v1/roles", Ct)).StatusCode);

        var details = (await (await admin.GetAsync($"/api/v1/users/{userId}", Ct)).ReadApiAsync<UserDetailsDto>()).Data!;
        Assert.Equal([SystemRoles.User], details.Roles);
        Assert.Equal([PlatformPermissions.RolesView], details.PlatformPermissions);
        Assert.Equal(2, details.DirectPermissions.Count);

        var me = (await (await user.GetAsync("/api/v1/users/me", Ct)).ReadApiAsync<CurrentUserDto>()).Data!;
        Assert.Equal([PlatformPermissions.RolesView], me.Permissions);

        Assert.Equal(HttpStatusCode.OK, (await admin.DeleteAsync($"/api/v1/users/{userId}/permissions/{rolesView}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await user.GetAsync("/api/v1/roles", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"/api/v1/users/{userId}/permissions/{rolesView}", Ct)).StatusCode);
    }

    [Fact]
    public async Task PermissionAssigner_GrantsOnlyPlatformPermissionsTheyHold()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanupAdmin = admin;
        var appPermission = await admin.CreatePermissionAsync(TestClients.Spa);
        var role = await admin.CreateRoleAsync();

        var (assigner, assignerId) = await factory.SignedInWithPermissionsAsync(PlatformPermissions.PermissionsAssign);
        using var cleanupAssigner = assigner;
        var (_, targetId) = await factory.CreateVerifiedUserAsync();
        var usersView = await factory.PlatformPermissionIdAsync(PlatformPermissions.UsersView);
        var permissionsAssign = await factory.PlatformPermissionIdAsync(PlatformPermissions.PermissionsAssign);

        var toSelf = await assigner.PostAsync($"/api/v1/users/{assignerId}/permissions", new { permissionId = usersView });
        Assert.Equal(HttpStatusCode.Forbidden, toSelf.StatusCode);
        Assert.Equal(AdministrationRules.UnheldPermissionMessage, (await toSelf.ReadApiAsync<object>()).Message);
        Assert.Equal(HttpStatusCode.Forbidden, (await assigner.GrantToRoleAsync(role.Id, usersView)).StatusCode);

        // A platform permission they hold, and any application permission, can be passed on.
        Assert.Equal(HttpStatusCode.OK, (await assigner.PostAsync($"/api/v1/users/{targetId}/permissions", new { permissionId = permissionsAssign })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await assigner.PostAsync($"/api/v1/users/{targetId}/permissions", new { permissionId = appPermission.Id })).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await assigner.GrantToRoleAsync(role.Id, appPermission.Id)).StatusCode);
    }

    [Fact]
    public async Task OnlySuperAdmin_ChangesAnAdministratorsPermissions()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanupAdmin = admin;
        var (superAdmin, _) = await factory.SignedInWithRolesAsync(SystemRoles.SuperAdmin);
        using var cleanupSuperAdmin = superAdmin;
        var (_, otherAdminId) = await factory.CreateVerifiedUserAsync();
        await factory.AddToRolesAsync(otherAdminId, SystemRoles.Admin);
        var appPermission = await admin.CreatePermissionAsync(TestClients.Spa);

        var byAdmin = await admin.PostAsync($"/api/v1/users/{otherAdminId}/permissions", new { permissionId = appPermission.Id });
        Assert.Equal(HttpStatusCode.Forbidden, byAdmin.StatusCode);
        Assert.Equal(AdministrationRules.AdministratorMessage, (await byAdmin.ReadApiAsync<object>()).Message);

        Assert.Equal(HttpStatusCode.OK,
            (await superAdmin.PostAsync($"/api/v1/users/{otherAdminId}/permissions", new { permissionId = appPermission.Id })).StatusCode);
    }

    [Fact]
    public async Task SuperAdmin_HoldsEveryPlatformPermissionButNoApplicationPermissions()
    {
        var (superAdmin, superAdminId) = await factory.SignedInWithRolesAsync(SystemRoles.SuperAdmin);
        using var cleanup = superAdmin;
        await superAdmin.CreatePermissionAsync(TestClients.Spa);

        var details = (await (await superAdmin.GetAsync($"/api/v1/users/{superAdminId}", Ct)).ReadApiAsync<UserDetailsDto>()).Data!;

        Assert.Equal(PlatformPermissions.All.Order(), details.PlatformPermissions.Order());
        Assert.Empty(details.DirectPermissions);
    }

    [Fact]
    public async Task Users_AreListedAndSearchable()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;
        var (email, userId) = await factory.CreateVerifiedUserAsync();

        var found = (await (await admin.GetAsync($"/api/v1/users?search={Uri.EscapeDataString(email)}", Ct))
            .ReadApiAsync<PagedResult<UserSummaryDto>>()).Data!;

        Assert.Equal(userId, Assert.Single(found.Items).Id);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/v1/users/{Guid.NewGuid()}", Ct)).StatusCode);
    }
}
