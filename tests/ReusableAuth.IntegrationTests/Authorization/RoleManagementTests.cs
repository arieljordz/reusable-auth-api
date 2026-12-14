using System.Net;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Application.Common.Authorization;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Permissions;
using ReusableAuth.Application.Features.Roles.DTOs;
using ReusableAuth.Application.Features.Users.DTOs;
using ReusableAuth.Domain.Constants;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Authorization;

[Collection(ApiCollection.Name)]
public sealed class RoleManagementTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task RoleEndpoints_RequireAuthenticationAndPermission()
    {
        using var anonymous = factory.CreateBrowserClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/roles", Ct)).StatusCode);

        var (user, _) = await factory.SignedInWithRolesAsync();
        using var cleanup = user;
        Assert.Equal(HttpStatusCode.Forbidden, (await user.GetAsync("/api/v1/roles", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await user.PostAsync("/api/v1/roles", new { name = "Sneaky" })).StatusCode);
        var forbidden = await (await user.GetAsync("/api/v1/users", Ct)).ReadApiAsync<object>();
        Assert.False(forbidden.Success);
    }

    [Fact]
    public async Task Admin_ListsRolesWithPaging()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;

        var response = await admin.GetAsync("/api/v1/roles?pageSize=100", Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var page = (await response.ReadApiAsync<PagedResult<RoleDto>>()).Data!;
        Assert.Equal(1, page.Page);
        Assert.All(SystemRoles.All, name => Assert.Contains(page.Items, r => r.Name == name && r.IsSystemRole));

        var firstOnly = (await (await admin.GetAsync("/api/v1/roles?pageSize=1", Ct)).ReadApiAsync<PagedResult<RoleDto>>()).Data!;
        Assert.Single(firstOnly.Items);
        Assert.Equal(page.TotalCount, firstOnly.TotalCount);

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.GetAsync("/api/v1/roles?pageSize=1000", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.GetAsync("/api/v1/roles?page=0", Ct)).StatusCode);
    }

    [Fact]
    public async Task Admin_CreatesUpdatesAndDeletesRole()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;
        var name = AdminApi.UniqueName("Editors");

        var created = await admin.PostAsync("/api/v1/roles", new { name, description = "Edits content" });
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var role = (await created.ReadApiAsync<RoleDto>()).Data!;
        Assert.Equal(name, role.Name);
        Assert.False(role.IsSystemRole);
        Assert.Equal($"/api/v1/roles/{role.Id}", created.Headers.Location!.AbsolutePath);

        var duplicate = await admin.PostAsync("/api/v1/roles", new { name = name.ToUpperInvariant() });
        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
        Assert.Equal(PermissionMessages.DuplicateRole, (await duplicate.ReadApiAsync<object>()).Message);

        var renamed = await admin.PutAsync($"/api/v1/roles/{role.Id}", new { name = name + "X", description = (string?)null });
        Assert.Equal(HttpStatusCode.OK, renamed.StatusCode);
        Assert.Equal(name + "X", (await renamed.ReadApiAsync<RoleDto>()).Data!.Name);

        Assert.Equal(HttpStatusCode.OK, (await admin.DeleteAsync($"/api/v1/roles/{role.Id}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/v1/roles/{role.Id}", Ct)).StatusCode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("1Leading digit")]
    [InlineData("Bad<script>")]
    public async Task CreateRole_RejectsInvalidNames(string name)
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;

        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsync("/api/v1/roles", new { name })).StatusCode);
    }

    [Fact]
    public async Task SystemRoles_CannotBeRenamedOrDeleted()
    {
        var (superAdmin, _) = await factory.SignedInWithRolesAsync(SystemRoles.SuperAdmin);
        using var cleanup = superAdmin;
        var managerId = await factory.RoleIdAsync(SystemRoles.Manager);

        var rename = await superAdmin.PutAsync($"/api/v1/roles/{managerId}", new { name = "Supervisor" });
        Assert.Equal(HttpStatusCode.Conflict, rename.StatusCode);
        Assert.Equal(PermissionMessages.SystemRoleRename, (await rename.ReadApiAsync<object>()).Message);

        var delete = await superAdmin.DeleteAsync($"/api/v1/roles/{managerId}", Ct);
        Assert.Equal(HttpStatusCode.Conflict, delete.StatusCode);
        Assert.Equal(PermissionMessages.SystemRoleDelete, (await delete.ReadApiAsync<object>()).Message);

        var describe = await superAdmin.PutAsync($"/api/v1/roles/{managerId}", new { name = SystemRoles.Manager, description = "Team leads" });
        Assert.Equal(HttpStatusCode.OK, describe.StatusCode);
    }

    [Fact]
    public async Task RoleWithMembers_CannotBeDeleted()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;
        var role = await admin.CreateRoleAsync();
        var (_, memberId) = await factory.CreateVerifiedUserAsync();
        Assert.Equal(HttpStatusCode.OK, (await admin.AddMemberAsync(role.Id, memberId)).StatusCode);

        var delete = await admin.DeleteAsync($"/api/v1/roles/{role.Id}", Ct);

        Assert.Equal(HttpStatusCode.Conflict, delete.StatusCode);
        Assert.Equal(PermissionMessages.RoleHasMembers, (await delete.ReadApiAsync<object>()).Message);

        var members = (await (await admin.GetAsync($"/api/v1/roles/{role.Id}/users", Ct)).ReadApiAsync<PagedResult<UserSummaryDto>>()).Data!;
        Assert.Equal(memberId, Assert.Single(members.Items).Id);
    }

    [Fact]
    public async Task AddingAndRemovingRoleMembers_ChangesAccessOnTheNextRequest()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanupAdmin = admin;
        var role = await admin.CreateRoleAsync();
        var usersView = await factory.PlatformPermissionIdAsync(PlatformPermissions.UsersView);
        Assert.Equal(HttpStatusCode.OK, (await admin.GrantToRoleAsync(role.Id, usersView)).StatusCode);

        var (user, userId) = await factory.SignedInWithRolesAsync();
        using var cleanupUser = user;
        Assert.Equal(HttpStatusCode.Forbidden, (await user.GetAsync("/api/v1/users", Ct)).StatusCode);

        var added = await admin.AddMemberAsync(role.Id, userId);
        Assert.Equal(HttpStatusCode.OK, added.StatusCode);
        Assert.Equal("User added to the role.", (await added.ReadApiAsync<object>()).Message);
        Assert.Equal("The user already has this role.", (await (await admin.AddMemberAsync(role.Id, userId)).ReadApiAsync<object>()).Message);

        // Same cookie as before: permissions are read from the database, not from the sign-in.
        Assert.Equal(HttpStatusCode.OK, (await user.GetAsync("/api/v1/users", Ct)).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await admin.DeleteAsync($"/api/v1/roles/{role.Id}/users/{userId}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await user.GetAsync("/api/v1/users", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"/api/v1/roles/{role.Id}/users/{userId}", Ct)).StatusCode);
    }

    [Fact]
    public async Task Admin_CannotHandOutOrChangeAdministrativeRoles()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;
        var (_, userId) = await factory.CreateVerifiedUserAsync();

        foreach (var roleName in SystemRoles.Administrative)
        {
            var roleId = await factory.RoleIdAsync(roleName);
            var response = await admin.AddMemberAsync(roleId, userId);
            Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
            Assert.Equal(AdministrationRules.AdministrativeRoleMessage, (await response.ReadApiAsync<object>()).Message);
        }

        var adminRole = await factory.RoleIdAsync(SystemRoles.Admin);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await admin.PutAsync($"/api/v1/roles/{adminRole}", new { name = SystemRoles.Admin, description = "Mine now" })).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden,
            (await admin.DeleteAsync($"/api/v1/roles/{adminRole}/permissions/{await factory.PlatformPermissionIdAsync(PlatformPermissions.RolesDelete)}", Ct)).StatusCode);
    }

    [Fact]
    public async Task Admin_CannotChangeTheRolesOfAnotherAdministrator()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;
        var (_, otherAdminId) = await factory.CreateVerifiedUserAsync();
        await factory.AddToRolesAsync(otherAdminId, SystemRoles.Admin);
        var managerRole = await factory.RoleIdAsync(SystemRoles.Manager);

        var response = await admin.AddMemberAsync(managerRole, otherAdminId);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal(AdministrationRules.AdministratorMessage, (await response.ReadApiAsync<object>()).Message);
    }

    [Fact]
    public async Task SuperAdmin_ManagesAdministrators()
    {
        var (superAdmin, _) = await factory.SignedInWithRolesAsync(SystemRoles.SuperAdmin);
        using var cleanup = superAdmin;
        var (_, userId) = await factory.CreateVerifiedUserAsync();
        var adminRole = await factory.RoleIdAsync(SystemRoles.Admin);

        Assert.Equal(HttpStatusCode.OK, (await superAdmin.AddMemberAsync(adminRole, userId)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await superAdmin.DeleteAsync($"/api/v1/roles/{adminRole}/users/{userId}", Ct)).StatusCode);
    }

    [Fact]
    public async Task RoleAssigner_CannotHandOutPermissionsTheyDoNotHold()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanupAdmin = admin;
        var powerful = await admin.CreateRoleAsync();
        Assert.Equal(HttpStatusCode.OK,
            (await admin.GrantToRoleAsync(powerful.Id, await factory.PlatformPermissionIdAsync(PlatformPermissions.UsersView))).StatusCode);
        var harmless = await admin.CreateRoleAsync();

        // Can assign roles, but holds nothing else.
        var (assigner, assignerId) = await factory.SignedInWithPermissionsAsync(PlatformPermissions.RolesAssign);
        using var cleanupAssigner = assigner;
        var (_, targetId) = await factory.CreateVerifiedUserAsync();

        var escalate = await assigner.AddMemberAsync(powerful.Id, assignerId);
        Assert.Equal(HttpStatusCode.Forbidden, escalate.StatusCode);
        Assert.Equal(AdministrationRules.UnheldPermissionMessage, (await escalate.ReadApiAsync<object>()).Message);
        Assert.Equal(HttpStatusCode.Forbidden, (await assigner.AddMemberAsync(powerful.Id, targetId)).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await assigner.AddMemberAsync(harmless.Id, targetId)).StatusCode);
    }

    [Fact]
    public async Task AddMember_UnknownRoleOrUser_Returns404()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;
        var role = await admin.CreateRoleAsync();
        var (_, userId) = await factory.CreateVerifiedUserAsync();

        Assert.Equal(HttpStatusCode.NotFound, (await admin.AddMemberAsync(Guid.NewGuid(), userId)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.AddMemberAsync(role.Id, Guid.NewGuid())).StatusCode);
    }

    [Fact]
    public async Task RemovingTheLastMember_IsRefusedWhenTheRoleMustKeepOne()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;
        var role = await admin.CreateRoleAsync();
        var (_, first) = await factory.CreateVerifiedUserAsync();
        var (_, second) = await factory.CreateVerifiedUserAsync();
        Assert.Equal(HttpStatusCode.OK, (await admin.AddMemberAsync(role.Id, first)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await admin.AddMemberAsync(role.Id, second)).StatusCode);

        // The SuperAdmin role uses this rule; other tests keep creating SuperAdmins, so it is exercised on a custom role.
        await using var scope = factory.Services.CreateAsyncScope();
        var roles = scope.ServiceProvider.GetRequiredService<IRoleService>();

        Assert.Equal(RoleMembershipChange.Done, await roles.RemoveMemberAsync(role.Id, first, keepLastMember: true, Ct));
        Assert.Equal(RoleMembershipChange.LastMember, await roles.RemoveMemberAsync(role.Id, second, keepLastMember: true, Ct));
        Assert.Equal(1, (await roles.FindAsync(role.Id, Ct))!.UserCount);
    }
}
