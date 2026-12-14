using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Application.Features.Permissions.DTOs;
using ReusableAuth.Application.Features.Roles.DTOs;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Infrastructure.Identity;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.IntegrationTests.Infrastructure;

/// <summary>Helpers for the role and permission tests. Setup goes straight to the database; behavior is tested over HTTP.</summary>
public static class AdminApi
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>A new verified user with the given roles (on top of User), signed in on a new client.</summary>
    public static async Task<(HttpClient Client, Guid UserId)> SignedInWithRolesAsync(
        this ReusableAuthApiFactory factory, params string[] roles)
    {
        var (email, userId) = await factory.CreateVerifiedUserAsync();
        await factory.AddToRolesAsync(userId, roles);

        var client = factory.CreateBrowserClient();
        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email)).StatusCode);
        return (client, userId);
    }

    /// <summary>A new verified user holding the given platform permissions directly, signed in on a new client.</summary>
    public static async Task<(HttpClient Client, Guid UserId)> SignedInWithPermissionsAsync(
        this ReusableAuthApiFactory factory, params string[] platformPermissions)
    {
        var (client, userId) = await factory.SignedInWithRolesAsync();
        await factory.GrantDirectAsync(userId, platformPermissions);
        return (client, userId);
    }

    public static async Task AddToRolesAsync(this ReusableAuthApiFactory factory, Guid userId, params string[] roles)
    {
        if (roles.Length == 0)
        {
            return;
        }

        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = await users.FindByIdAsync(userId.ToString());
        Assert.True((await users.AddToRolesAsync(user!, roles)).Succeeded);
    }

    public static async Task GrantDirectAsync(this ReusableAuthApiFactory factory, Guid userId, params string[] platformPermissions)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        foreach (var name in platformPermissions)
        {
            var permission = await db.Permissions.SingleAsync(p => p.ClientId == null && p.Name == name, Ct);
            db.UserPermissions.Add(new UserPermission(userId, permission.Id));
        }

        await db.SaveChangesAsync(Ct);
    }

    public static async Task<Guid> RoleIdAsync(this ReusableAuthApiFactory factory, string roleName)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var roles = scope.ServiceProvider.GetRequiredService<RoleManager<ApplicationRole>>();
        return (await roles.FindByNameAsync(roleName))!.Id;
    }

    public static async Task<Guid> PlatformPermissionIdAsync(this ReusableAuthApiFactory factory, string name)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        return await db.Permissions.Where(p => p.ClientId == null && p.Name == name).Select(p => p.Id).SingleAsync(Ct);
    }

    public static string UniqueName(string prefix) => $"{prefix}{Guid.NewGuid():N}"[..Math.Min(prefix.Length + 12, 60)];

    public static async Task<RoleDto> CreateRoleAsync(this HttpClient admin, string? name = null)
    {
        var response = await admin.PostAsync("/api/v1/roles", new { name = name ?? UniqueName("Role"), description = "Test role" });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.ReadApiAsync<RoleDto>()).Data!;
    }

    public static async Task<PermissionDto> CreatePermissionAsync(this HttpClient admin, string clientId, string? name = null)
    {
        var response = await admin.PostAsync("/api/v1/permissions", new { clientId, name = name ?? $"{UniqueName("Area")}.View" });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.ReadApiAsync<PermissionDto>()).Data!;
    }

    public static Task<HttpResponseMessage> GrantToRoleAsync(this HttpClient admin, Guid roleId, Guid permissionId) =>
        admin.PostAsync($"/api/v1/roles/{roleId}/permissions", new { permissionId });

    public static Task<HttpResponseMessage> AddMemberAsync(this HttpClient admin, Guid roleId, Guid userId) =>
        admin.PostAsync($"/api/v1/roles/{roleId}/users", new { userId });

    public static Task<HttpResponseMessage> PutAsync(this HttpClient client, string path, object body) =>
        client.PutAsJsonAsync(path, body, AuthApi.Json, Ct);
}
