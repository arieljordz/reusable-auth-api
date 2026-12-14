using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Oidc;

[Collection(ApiCollection.Name)]
public sealed class ClientCredentialsTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static Dictionary<string, string> Request(string clientId, string? secret, string scope = "reusableauth.api")
    {
        var form = new Dictionary<string, string> { ["grant_type"] = "client_credentials", ["client_id"] = clientId, ["scope"] = scope };
        if (secret is not null)
        {
            form["client_secret"] = secret;
        }

        return form;
    }

    [Fact]
    public async Task ConfidentialClient_GetsAnAccessTokenOnly()
    {
        using var client = factory.CreateBrowserClient();

        var tokens = await client.TokenRequestAsync(Request(TestClients.Service, TestClients.ServiceSecret));

        Assert.Equal(HttpStatusCode.OK, tokens.StatusCode);
        Assert.NotNull(tokens.AccessToken);
        Assert.Null(tokens.RefreshToken);
        Assert.Null(tokens.IdToken);

        var validation = await client.ValidateJwtAsync(tokens.AccessToken!, "reusableauth-api");
        Assert.True(validation.IsValid, validation.Exception?.Message);
        Assert.Equal(TestClients.Service, validation.Claims["sub"]);
    }

    [Fact]
    public async Task ServiceToken_IsNotAUser()
    {
        using var client = factory.CreateBrowserClient();
        var tokens = await client.TokenRequestAsync(Request(TestClients.Service, TestClients.ServiceSecret));

        var response = await client.GetWithTokenAsync("/api/v1/users/me", tokens.AccessToken!);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task WrongSecret_IsRejected()
    {
        using var client = factory.CreateBrowserClient();

        var tokens = await client.TokenRequestAsync(Request(TestClients.Service, "wrong-secret-wrong-secret-wrong-secret"));

        Assert.Equal("invalid_client", tokens.Error);
        Assert.Equal(HttpStatusCode.Unauthorized, tokens.StatusCode);
        Assert.Null(tokens.AccessToken);
    }

    [Fact]
    public async Task MissingSecret_IsRejected()
    {
        using var client = factory.CreateBrowserClient();

        var tokens = await client.TokenRequestAsync(Request(TestClients.Service, secret: null));

        Assert.Contains(tokens.Error, new[] { "invalid_client", "invalid_request" });
        Assert.Null(tokens.AccessToken);
    }

    [Fact]
    public async Task PublicClient_CannotUseClientCredentials()
    {
        using var client = factory.CreateBrowserClient();

        var tokens = await client.TokenRequestAsync(Request(TestClients.Spa, secret: null));

        Assert.NotNull(tokens.Error);
        Assert.Null(tokens.AccessToken);
    }

    [Fact]
    public async Task ScopeNotGrantedToTheClient_IsRejected()
    {
        using var client = factory.CreateBrowserClient();

        var tokens = await client.TokenRequestAsync(Request(TestClients.Service, TestClients.ServiceSecret, "reusableauth.api email"));

        Assert.Contains(tokens.Error, new[] { "invalid_scope", "invalid_request" });
        Assert.Null(tokens.AccessToken);
    }

    [Fact]
    public async Task Introspection_ReflectsRevocation()
    {
        using var client = factory.CreateBrowserClient();
        var tokens = await client.TokenRequestAsync(Request(TestClients.Service, TestClients.ServiceSecret));
        var credentials = new Dictionary<string, string>
        {
            ["client_id"] = TestClients.Service,
            ["client_secret"] = TestClients.ServiceSecret,
            ["token"] = tokens.AccessToken!,
        };

        async Task<JsonElement> IntrospectAsync() =>
            await (await client.PostFormAsync("/connect/introspect", credentials)).Content.ReadFromJsonAsync<JsonElement>(Ct);

        var active = await IntrospectAsync();
        Assert.True(active.GetProperty("active").GetBoolean());
        Assert.Equal(TestClients.Service, active.GetProperty("sub").GetString());

        Assert.Equal(HttpStatusCode.OK, (await client.PostFormAsync("/connect/revoke", credentials)).StatusCode);

        Assert.False((await IntrospectAsync()).GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task Introspection_OfAnotherClientsToken_RevealsNothing()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;

        var response = await browser.PostFormAsync("/connect/introspect", new Dictionary<string, string>
        {
            ["client_id"] = TestClients.Service,
            ["client_secret"] = TestClients.ServiceSecret,
            ["token"] = tokens.AccessToken!,
        });
        var result = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);

        // test-service is neither the audience nor the presenter of a user's token, so it learns nothing.
        Assert.False(result.GetProperty("active").GetBoolean());
        Assert.False(result.TryGetProperty("sub", out _));
    }
}
