using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;
using ReusableAuth.Application.Features.Clients.DTOs;
using ReusableAuth.Application.Features.Permissions.DTOs;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;
using ReusableAuth.IntegrationTests.Infrastructure;
using ReusableAuth.Infrastructure.OpenIddict;

namespace ReusableAuth.IntegrationTests.Clients;

[Collection(ApiCollection.Name)]
public sealed class ClientManagementTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static readonly string[] AllClientPermissions =
    [
        PlatformPermissions.ClientsView, PlatformPermissions.ClientsCreate,
        PlatformPermissions.ClientsUpdate, PlatformPermissions.ClientsDelete,
    ];

    private static string NewClientId(string prefix) => $"{prefix}-{Guid.NewGuid():N}"[..(prefix.Length + 13)];

    private static object ServiceClient(string clientId) => new
    {
        clientId,
        clientType = "Confidential",
        displayName = "Inventory worker",
        consentType = "Implicit",
        grantTypes = new[] { "ClientCredentials" },
        scopes = new[] { "reusableauth.api" },
    };

    private static string OriginOf(string clientId) => $"https://{clientId}.example.test";

    private static string RedirectUriOf(string clientId) => OriginOf(clientId) + "/callback";

    private static object BrowserClient(string clientId, bool refresh = true) => new
    {
        clientId,
        clientType = "Public",
        displayName = "Shop",
        consentType = "Implicit",
        grantTypes = refresh ? new[] { "AuthorizationCode", "RefreshToken" } : new[] { "AuthorizationCode" },
        redirectUris = new[] { RedirectUriOf(clientId) },
        postLogoutRedirectUris = new[] { OriginOf(clientId) + "/" },
        scopes = refresh ? new[] { "openid", "profile", "offline_access" } : new[] { "openid", "profile" },
    };

    private static Dictionary<string, string> ClientCredentials(string clientId, string secret) => new()
    {
        ["grant_type"] = "client_credentials",
        ["client_id"] = clientId,
        ["client_secret"] = secret,
        ["scope"] = "reusableauth.api",
    };

    private async Task<HttpClient> AdminAsync() => (await factory.SignedInWithPermissionsAsync(AllClientPermissions)).Client;

    private static async Task<RegisteredClientDto> RegisterAsync(HttpClient admin, object body)
    {
        var response = await admin.PostAsync("/api/v1/clients", body);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.ReadApiAsync<RegisteredClientDto>()).Data!;
    }

    /// <summary>A signed-in user's tokens from the authorization code flow of a client registered through the API.</summary>
    private async Task<TokenResponse> SignInAsync(string clientId, string scope = "openid profile offline_access")
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        var pkce = Pkce.Create();
        var code = await browser.GetCodeAsync(clientId, RedirectUriOf(clientId), scope, pkce);
        var tokens = await browser.RedeemCodeAsync(clientId, code, RedirectUriOf(clientId), pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, tokens.StatusCode);
        return tokens;
    }

    private async Task<HttpResponseMessage> PreflightAsync(string origin)
    {
        using var client = factory.CreateBrowserClient();
        var request = new HttpRequestMessage(HttpMethod.Options, "/connect/token");
        request.Headers.Add("Origin", origin);
        request.Headers.Add("Access-Control-Request-Method", "POST");
        return await client.SendAsync(request, Ct);
    }

    [Fact]
    public async Task ClientEndpoints_RequireTheirPermissions()
    {
        using var anonymous = factory.CreateBrowserClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/clients", Ct)).StatusCode);

        var (viewer, _) = await factory.SignedInWithPermissionsAsync(PlatformPermissions.ClientsView);
        Assert.Equal(HttpStatusCode.OK, (await viewer.GetAsync("/api/v1/clients", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync("/api/v1/clients", ServiceClient(NewClientId("svc")))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.PostAsync($"/api/v1/clients/{TestClients.Service}/secret")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.DeleteAsync($"/api/v1/clients/{TestClients.Spa}", Ct)).StatusCode);

        var (user, _) = await factory.SignedInWithRolesAsync();
        Assert.Equal(HttpStatusCode.Forbidden, (await user.GetAsync($"/api/v1/clients/{TestClients.Spa}", Ct)).StatusCode);
    }

    [Fact]
    public async Task ConfidentialClient_GetsASecretOnce_AndRotationReplacesIt()
    {
        using var admin = await AdminAsync();
        var clientId = NewClientId("svc");

        var response = await admin.PostAsync("/api/v1/clients", ServiceClient(clientId));
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        Assert.EndsWith($"/api/v1/clients/{clientId}", response.Headers.Location!.ToString());
        Assert.True(response.Headers.CacheControl?.NoStore);
        var registered = (await response.ReadApiAsync<RegisteredClientDto>()).Data!;

        Assert.Equal(ClientType.Confidential, registered.Client.ClientType);
        Assert.Equal(ClientManagedBy.Api, registered.Client.ManagedBy);
        Assert.Equal(ClientStatus.Active, registered.Client.Status);
        Assert.NotNull(registered.Client.CreatedAtUtc);
        Assert.Equal(43, registered.ClientSecret!.Length);

        // The secret is never shown again.
        var read = await admin.GetAsync($"/api/v1/clients/{clientId}", Ct);
        var body = await read.Content.ReadAsStringAsync(Ct);
        Assert.DoesNotContain(registered.ClientSecret, body);
        Assert.DoesNotContain("secret", body, StringComparison.OrdinalIgnoreCase);

        using var service = factory.CreateBrowserClient();
        Assert.Equal(HttpStatusCode.OK, (await service.TokenRequestAsync(ClientCredentials(clientId, registered.ClientSecret))).StatusCode);

        var rotated = await admin.PostAsync($"/api/v1/clients/{clientId}/secret");
        Assert.Equal(HttpStatusCode.OK, rotated.StatusCode);
        var newSecret = (await rotated.ReadApiAsync<ClientSecretDto>()).Data!.ClientSecret;
        Assert.NotEqual(registered.ClientSecret, newSecret);

        Assert.Equal("invalid_client", (await service.TokenRequestAsync(ClientCredentials(clientId, registered.ClientSecret))).Error);
        Assert.Equal(HttpStatusCode.OK, (await service.TokenRequestAsync(ClientCredentials(clientId, newSecret))).StatusCode);
    }

    [Fact]
    public async Task PublicClient_HasNoSecret_SignsUsersIn_AndItsOriginMayCallTheTokenEndpoint()
    {
        using var admin = await AdminAsync();
        var clientId = NewClientId("shop");

        var registered = await RegisterAsync(admin, BrowserClient(clientId));

        Assert.Null(registered.ClientSecret);
        Assert.Equal(["openid", "profile", "offline_access"], registered.Client.Scopes);
        Assert.Equal([ClientGrantType.AuthorizationCode, ClientGrantType.RefreshToken], registered.Client.GrantTypes);

        var tokens = await SignInAsync(clientId);
        Assert.NotNull(tokens.RefreshToken);

        var preflight = await PreflightAsync(OriginOf(clientId));
        Assert.Equal(OriginOf(clientId), preflight.Headers.GetValues("Access-Control-Allow-Origin").Single());

        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync($"/api/v1/clients/{clientId}/secret")).StatusCode);
    }

    [Fact]
    public async Task DisablingAClient_RevokesItsTokens_AndBlocksItUntilEnabled()
    {
        using var admin = await AdminAsync();
        var clientId = NewClientId("shop");
        await RegisterAsync(admin, BrowserClient(clientId));
        var tokens = await SignInAsync(clientId);

        var disabled = await admin.PutAsync($"/api/v1/clients/{clientId}/status", new { status = "Disabled" });
        Assert.Equal(HttpStatusCode.OK, disabled.StatusCode);
        Assert.Equal(ClientStatus.Disabled, (await disabled.ReadApiAsync<ClientDto>()).Data!.Status);

        using var browser = factory.CreateBrowserClient();
        Assert.NotEqual(HttpStatusCode.OK, (await browser.RefreshAsync(clientId, tokens.RefreshToken!)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetWithTokenAsync("/connect/userinfo", tokens.AccessToken!)).StatusCode);

        var (user, _, _) = await factory.SignedInUserAsync();
        var authorize = await user.GetAsync(OidcApi.AuthorizeUrl(clientId, RedirectUriOf(clientId), "openid", Pkce.Create()), Ct);
        Assert.Equal("unauthorized_client", await authorize.AuthorizationErrorAsync(RedirectUriOf(clientId)));

        Assert.False((await PreflightAsync(OriginOf(clientId))).Headers.Contains("Access-Control-Allow-Origin"));

        Assert.Equal(HttpStatusCode.OK, (await admin.PutAsync($"/api/v1/clients/{clientId}/status", new { status = "Active" })).StatusCode);
        Assert.NotNull((await SignInAsync(clientId)).AccessToken);
    }

    [Fact]
    public async Task DisabledConfidentialClient_CannotUseClientCredentials()
    {
        using var admin = await AdminAsync();
        var clientId = NewClientId("svc");
        var secret = (await RegisterAsync(admin, ServiceClient(clientId))).ClientSecret!;
        using var service = factory.CreateBrowserClient();
        var token = await service.TokenRequestAsync(ClientCredentials(clientId, secret));

        await admin.PutAsync($"/api/v1/clients/{clientId}/status", new { status = "Disabled" });

        var refused = await service.TokenRequestAsync(ClientCredentials(clientId, secret));
        Assert.Equal("invalid_client", refused.Error);

        // Its access token was revoked with it, and the management API checks token entries.
        Assert.Equal(HttpStatusCode.Unauthorized, (await service.GetWithTokenAsync("/api/v1/users/me", token.AccessToken!)).StatusCode);
    }

    [Fact]
    public async Task Updating_RevokesTokensOnlyWhenAccessIsReduced()
    {
        using var admin = await AdminAsync();
        var clientId = NewClientId("shop");
        await RegisterAsync(admin, BrowserClient(clientId));
        var tokens = await SignInAsync(clientId);

        var renamed = await admin.PutAsync($"/api/v1/clients/{clientId}", new
        {
            displayName = "Shop (renamed)",
            consentType = "Implicit",
            grantTypes = new[] { "AuthorizationCode", "RefreshToken" },
            redirectUris = new[] { RedirectUriOf(clientId), OriginOf(clientId) + "/silent" },
            postLogoutRedirectUris = new[] { OriginOf(clientId) + "/" },
            scopes = new[] { "openid", "profile", "email", "offline_access" },
        });
        Assert.Equal(HttpStatusCode.OK, renamed.StatusCode);
        var dto = (await renamed.ReadApiAsync<ClientDto>()).Data!;
        Assert.Equal("Shop (renamed)", dto.DisplayName);
        Assert.Contains("email", dto.Scopes);
        Assert.NotNull(dto.UpdatedAtUtc);

        using var browser = factory.CreateBrowserClient();
        var refreshed = await browser.RefreshAsync(clientId, tokens.RefreshToken!);
        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);

        var reduced = await admin.PutAsync($"/api/v1/clients/{clientId}", new
        {
            displayName = "Shop",
            consentType = "Implicit",
            grantTypes = new[] { "AuthorizationCode" },
            redirectUris = new[] { RedirectUriOf(clientId) },
            scopes = new[] { "openid", "profile" },
        });
        Assert.Equal(HttpStatusCode.OK, reduced.StatusCode);
        Assert.Contains("revoked", (await reduced.ReadApiAsync<ClientDto>()).Message);

        Assert.NotEqual(HttpStatusCode.OK, (await browser.RefreshAsync(clientId, refreshed.RefreshToken!)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetWithTokenAsync("/connect/userinfo", refreshed.AccessToken!)).StatusCode);
    }

    [Fact]
    public async Task DeletingAClient_RemovesItsPermissionsAndTokens()
    {
        using var admin = await AdminAsync();
        var clientId = NewClientId("svc");
        var secret = (await RegisterAsync(admin, ServiceClient(clientId))).ClientSecret!;

        var (permissionAdmin, _) = await factory.SignedInWithPermissionsAsync(
            PlatformPermissions.PermissionsView, PlatformPermissions.PermissionsCreate, PlatformPermissions.PermissionsAssign,
            PlatformPermissions.RolesCreate);
        var permission = await permissionAdmin.CreatePermissionAsync(clientId);
        var role = await permissionAdmin.CreateRoleAsync();
        Assert.Equal(HttpStatusCode.OK, (await permissionAdmin.GrantToRoleAsync(role.Id, permission.Id)).StatusCode);

        var deleted = await admin.DeleteAsync($"/api/v1/clients/{clientId}", Ct);

        Assert.Equal(HttpStatusCode.OK, deleted.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync($"/api/v1/clients/{clientId}", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await permissionAdmin.GetAsync($"/api/v1/permissions/{permission.Id}", Ct)).StatusCode);
        var remaining = await permissionAdmin.GetAsync($"/api/v1/permissions?clientId={clientId}", Ct);
        Assert.Equal(0, (await remaining.ReadApiAsync<Application.Common.Models.PagedResult<PermissionDto>>()).Data!.TotalCount);

        using var service = factory.CreateBrowserClient();
        Assert.Equal("invalid_client", (await service.TokenRequestAsync(ClientCredentials(clientId, secret))).Error);
        Assert.Equal(HttpStatusCode.NotFound, (await admin.DeleteAsync($"/api/v1/clients/{clientId}", Ct)).StatusCode);
    }

    [Fact]
    public async Task ConfiguredClients_AreReadOnly()
    {
        using var admin = await AdminAsync();

        var spa = (await (await admin.GetAsync($"/api/v1/clients/{TestClients.Spa}", Ct)).ReadApiAsync<ClientDto>()).Data!;
        Assert.Equal(ClientManagedBy.Configuration, spa.ManagedBy);
        Assert.Contains(TestClients.SpaRedirectUri, spa.RedirectUris);

        var update = await admin.PutAsync($"/api/v1/clients/{TestClients.Spa}", BrowserClient(TestClients.Spa));
        Assert.Equal(HttpStatusCode.Conflict, update.StatusCode);
        Assert.Contains("configuration", (await update.ReadApiAsync<object>()).Message);

        Assert.Equal(HttpStatusCode.Conflict,
            (await admin.PutAsync($"/api/v1/clients/{TestClients.Spa}/status", new { status = "Disabled" })).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.PostAsync($"/api/v1/clients/{TestClients.Service}/secret")).StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, (await admin.DeleteAsync($"/api/v1/clients/{TestClients.Service}", Ct)).StatusCode);

        using var service = factory.CreateBrowserClient();
        Assert.Equal(HttpStatusCode.OK,
            (await service.TokenRequestAsync(ClientCredentials(TestClients.Service, TestClients.ServiceSecret))).StatusCode);
    }

    [Fact]
    public async Task InvalidRegistrations_AreRejectedByField()
    {
        using var admin = await AdminAsync();

        async Task<IReadOnlyList<string?>> ErrorFieldsAsync(object body)
        {
            var response = await admin.PostAsync("/api/v1/clients", body);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            return [.. (await response.ReadApiAsync<object>()).Errors!.Select(error => error.Field)];
        }

        Assert.Contains("clientId", await ErrorFieldsAsync(ServiceClient("Has Upper Case")));
        Assert.Contains("redirectUris", await ErrorFieldsAsync(new
        {
            clientId = NewClientId("shop"), clientType = "Public", consentType = "Implicit",
            grantTypes = new[] { "AuthorizationCode" },
            redirectUris = new[] { "https://*.example.test/callback" },
            scopes = new[] { "openid" },
        }));
        Assert.Contains("redirectUris", await ErrorFieldsAsync(new
        {
            clientId = NewClientId("shop"), clientType = "Public", consentType = "Implicit",
            grantTypes = new[] { "AuthorizationCode" },
            redirectUris = new[] { "http://shop.example.test/callback" },
            scopes = new[] { "openid" },
        }));
        Assert.Contains("grantTypes", await ErrorFieldsAsync(new
        {
            clientId = NewClientId("shop"), clientType = "Public", consentType = "Implicit",
            grantTypes = new[] { "ClientCredentials" },
            scopes = new[] { "reusableauth.api" },
        }));
        Assert.Contains("scopes", await ErrorFieldsAsync(new
        {
            clientId = NewClientId("svc"), clientType = "Confidential", consentType = "Implicit",
            grantTypes = new[] { "ClientCredentials" },
            scopes = new[] { "email" },
        }));
        Assert.Contains("grantTypes", await ErrorFieldsAsync(new { clientId = NewClientId("svc"), clientType = "Confidential" }));

        var duplicate = await admin.PostAsync("/api/v1/clients", ServiceClient(TestClients.Service));
        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);

        Assert.Equal(HttpStatusCode.NotFound, (await admin.GetAsync("/api/v1/clients/no-such-client", Ct)).StatusCode);
    }

    [Fact]
    public async Task List_IsPagedAndSearchable()
    {
        using var admin = await AdminAsync();
        var prefix = $"list{Guid.NewGuid():N}"[..12];
        await RegisterAsync(admin, ServiceClient($"{prefix}-a"));
        await RegisterAsync(admin, ServiceClient($"{prefix}-b"));
        await RegisterAsync(admin, ServiceClient($"{prefix}-c"));

        var page = (await (await admin.GetAsync($"/api/v1/clients?search={prefix}&pageSize=2", Ct))
            .ReadApiAsync<Application.Common.Models.PagedResult<ClientDto>>()).Data!;

        Assert.Equal(3, page.TotalCount);
        Assert.Equal(2, page.TotalPages);
        Assert.Equal([$"{prefix}-a", $"{prefix}-b"], page.Items.Select(client => client.ClientId));
    }

    [Fact]
    public async Task ClientRemovedFromConfiguration_IsHandedOverToTheApi()
    {
        var clientId = NewClientId("legacy");
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var manager = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
            var descriptor = new OpenIddictApplicationDescriptor
            {
                ClientId = clientId,
                ClientType = OpenIddictConstants.ClientTypes.Public,
                DisplayName = "Legacy app",
                Permissions = { OpenIddictConstants.Permissions.Endpoints.Token },
            };
            descriptor.Properties["reusableauth:managed_by"] = JsonSerializer.SerializeToElement("Configuration");
            await manager.CreateAsync(descriptor, Ct);
        }

        using var admin = await AdminAsync();
        async Task<ClientManagedBy> ManagedByAsync(string id) =>
            (await (await admin.GetAsync($"/api/v1/clients/{id}", Ct)).ReadApiAsync<ClientDto>()).Data!.ManagedBy;

        Assert.Equal(ClientManagedBy.Configuration, await ManagedByAsync(clientId));

        await factory.Services.SeedOpenIddictAsync(Ct);

        Assert.Equal(ClientManagedBy.Api, await ManagedByAsync(clientId));
        Assert.Equal(ClientManagedBy.Configuration, await ManagedByAsync(TestClients.Spa));
        Assert.Equal(HttpStatusCode.OK, (await admin.DeleteAsync($"/api/v1/clients/{clientId}", Ct)).StatusCode);
    }
}
