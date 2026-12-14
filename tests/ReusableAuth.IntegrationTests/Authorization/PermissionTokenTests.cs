using System.Net;
using Microsoft.IdentityModel.JsonWebTokens;
using ReusableAuth.Domain.Constants;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Authorization;

/// <summary>Application permissions in access tokens, and permission checks for bearer tokens.</summary>
[Collection(ApiCollection.Name)]
public sealed class PermissionTokenTests(ReusableAuthApiFactory factory)
{
    private const string WithPermissions = TestClients.SpaScopes + " permissions";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string[] PermissionClaims(string accessToken) =>
        [.. new JsonWebToken(accessToken).Claims.Where(c => c.Type == AuthClaimTypes.Permission).Select(c => c.Value).Order()];

    [Fact]
    public async Task AccessToken_CarriesOnlyThisClientsPermissions()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanupAdmin = admin;
        var viaRole = await admin.CreatePermissionAsync(TestClients.Spa);
        var direct = await admin.CreatePermissionAsync(TestClients.Spa);
        var otherClient = await admin.CreatePermissionAsync(TestClients.Consent);
        var role = await admin.CreateRoleAsync();
        await admin.GrantToRoleAsync(role.Id, viaRole.Id);
        await admin.GrantToRoleAsync(role.Id, otherClient.Id);

        var (browser, userId, _, _) = await factory.SignInWithCodeFlowAsync(TestClients.SpaScopes);
        using var cleanupBrowser = browser;
        await admin.AddMemberAsync(role.Id, userId);
        await admin.PostAsync($"/api/v1/users/{userId}/permissions", new { permissionId = direct.Id });
        // Platform permissions never go into tokens, even for administrators.
        await factory.AddToRolesAsync(userId, SystemRoles.Admin);

        var pkce = Pkce.Create();
        var code = await browser.GetCodeAsync(TestClients.Spa, TestClients.SpaRedirectUri, WithPermissions, pkce);
        var tokens = await browser.RedeemCodeAsync(TestClients.Spa, code, TestClients.SpaRedirectUri, pkce.Verifier);

        Assert.Equal(HttpStatusCode.OK, tokens.StatusCode);
        Assert.Equal(new[] { viaRole.Name, direct.Name }.Order(), PermissionClaims(tokens.AccessToken!));
        Assert.DoesNotContain(AuthClaimTypes.Permission, new JsonWebToken(tokens.IdToken!).Claims.Select(c => c.Type));
    }

    [Fact]
    public async Task WithoutThePermissionsScope_TokensCarryNoPermissions()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanupAdmin = admin;
        var permission = await admin.CreatePermissionAsync(TestClients.Spa);

        var (browser, userId, _, _) = await factory.SignInWithCodeFlowAsync();
        using var cleanupBrowser = browser;
        await admin.PostAsync($"/api/v1/users/{userId}/permissions", new { permissionId = permission.Id });

        var pkce = Pkce.Create();
        var code = await browser.GetCodeAsync(TestClients.Spa, TestClients.SpaRedirectUri, TestClients.SpaScopes, pkce);
        var tokens = await browser.RedeemCodeAsync(TestClients.Spa, code, TestClients.SpaRedirectUri, pkce.Verifier);

        Assert.Empty(PermissionClaims(tokens.AccessToken!));
    }

    [Fact]
    public async Task Refresh_ReflectsPermissionChanges()
    {
        var (admin, _) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanupAdmin = admin;
        var first = await admin.CreatePermissionAsync(TestClients.Spa);
        var second = await admin.CreatePermissionAsync(TestClients.Spa);

        var (browser, userId, _, initial) = await factory.SignInWithCodeFlowAsync(WithPermissions);
        using var cleanupBrowser = browser;
        Assert.Empty(PermissionClaims(initial.AccessToken!));

        await admin.PostAsync($"/api/v1/users/{userId}/permissions", new { permissionId = first.Id });
        var granted = await browser.RefreshAsync(TestClients.Spa, initial.RefreshToken!);
        Assert.Equal([first.Name], PermissionClaims(granted.AccessToken!));

        await admin.DeleteAsync($"/api/v1/users/{userId}/permissions/{first.Id}", Ct);
        await admin.PostAsync($"/api/v1/users/{userId}/permissions", new { permissionId = second.Id });
        var changed = await browser.RefreshAsync(TestClients.Spa, granted.RefreshToken!);
        Assert.Equal([second.Name], PermissionClaims(changed.AccessToken!));
    }

    [Fact]
    public async Task BearerToken_LosesAccessAsSoonAsThePermissionIsRevoked()
    {
        var (superAdmin, _) = await factory.SignedInWithRolesAsync(SystemRoles.SuperAdmin);
        using var cleanupSuperAdmin = superAdmin;
        var (browser, userId, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanupBrowser = browser;
        using var api = factory.CreateBrowserClient();
        var adminRole = await factory.RoleIdAsync(SystemRoles.Admin);

        Assert.Equal(HttpStatusCode.Forbidden, (await api.GetWithTokenAsync("/api/v1/roles", tokens.AccessToken!)).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await superAdmin.AddMemberAsync(adminRole, userId)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await api.GetWithTokenAsync("/api/v1/roles", tokens.AccessToken!)).StatusCode);

        // The same, still unexpired token.
        Assert.Equal(HttpStatusCode.OK, (await superAdmin.DeleteAsync($"/api/v1/roles/{adminRole}/users/{userId}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await api.GetWithTokenAsync("/api/v1/roles", tokens.AccessToken!)).StatusCode);
    }

    [Fact]
    public async Task ClientCredentialsToken_HasNoPlatformPermissions()
    {
        using var client = factory.CreateBrowserClient();
        var tokens = await client.TokenRequestAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = TestClients.Service,
            ["client_secret"] = TestClients.ServiceSecret,
            ["scope"] = "reusableauth.api",
        });

        Assert.Equal(HttpStatusCode.Forbidden, (await client.GetWithTokenAsync("/api/v1/roles", tokens.AccessToken!)).StatusCode);
    }
}
