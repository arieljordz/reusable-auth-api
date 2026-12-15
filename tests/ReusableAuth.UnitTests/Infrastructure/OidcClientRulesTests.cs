using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.OpenIddict;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.UnitTests.Infrastructure;

public sealed class OidcClientRulesTests
{
    private static OidcClientDefinition Spa() => new()
    {
        ClientType = ClientType.Public,
        GrantTypes = [ClientGrantType.AuthorizationCode, ClientGrantType.RefreshToken],
        RedirectUris = ["https://app.example.com/callback"],
        PostLogoutRedirectUris = ["https://app.example.com/"],
        Scopes = ["openid", "profile", "offline_access", OidcConstants.ApiScope],
    };

    private static OidcClientDefinition Service() => new()
    {
        ClientType = ClientType.Confidential,
        ClientSecret = new string('s', OidcClientRules.MinimumSecretLength),
        GrantTypes = [ClientGrantType.ClientCredentials],
        Scopes = [OidcConstants.ApiScope],
    };

    [Fact]
    public void ValidClients_HaveNoErrors()
    {
        Assert.Empty(OidcClientRules.Validate("ecommerce-app", Spa()));
        Assert.Empty(OidcClientRules.Validate("inventory.worker", Service()));
    }

    [Theory]
    [InlineData("ab")]
    [InlineData("Upper-Case")]
    [InlineData("has space")]
    [InlineData("-leading-dash")]
    public void InvalidClientIds_AreRejected(string clientId) =>
        Assert.NotEmpty(OidcClientRules.Validate(clientId, Spa()));

    [Fact]
    public void PublicClientWithSecret_IsRejected()
    {
        var client = Spa();
        client.ClientSecret = "a-secret-a-public-client-could-never-keep";

        Assert.Contains(OidcClientRules.Validate("spa-app", client), error => error.Contains("must not have a client secret"));
    }

    [Fact]
    public void PublicClientUsingClientCredentials_IsRejected()
    {
        var client = Spa();
        client.GrantTypes.Add(ClientGrantType.ClientCredentials);

        Assert.Contains(OidcClientRules.Validate("spa-app", client), error => error.Contains("client credentials"));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("too-short")]
    public void ConfidentialClientWithoutStrongSecret_IsRejected(string? secret)
    {
        var client = Service();
        client.ClientSecret = secret;

        Assert.Contains(OidcClientRules.Validate("svc-app", client), error => error.Contains("client secret of at least"));
    }

    [Fact]
    public void CodeFlowWithoutRedirectUri_IsRejected()
    {
        var client = Spa();
        client.RedirectUris.Clear();

        Assert.Contains(OidcClientRules.Validate("spa-app", client), error => error.Contains("at least one redirect URI"));
    }

    [Fact]
    public void UserScopesWithoutCodeFlow_AreRejected()
    {
        var client = Service();
        client.Scopes.Add("email");

        Assert.Contains(OidcClientRules.Validate("svc-app", client), error => error.Contains("'email' requires the authorization code"));
    }

    [Fact]
    public void UnknownScope_IsRejected()
    {
        var client = Spa();
        client.Scopes.Add("admin");

        Assert.Contains(OidcClientRules.Validate("spa-app", client), error => error.Contains("'admin' is not supported"));
    }

    [Fact]
    public void ConfiguredApiScope_IsAccepted_ForServicesAndBrowserApps()
    {
        var apiScopes = new HashSet<string> { "orders.api" };
        var service = Service();
        service.Scopes.Add("orders.api");
        var spa = Spa();
        spa.Scopes.Add("orders.api");

        Assert.Empty(OidcClientRules.Validate("orders.worker", service, apiScopes));
        Assert.Empty(OidcClientRules.Validate("orders-app", spa, apiScopes));
        Assert.Contains(OidcClientRules.Validate("orders.worker", service), error => error.Contains("'orders.api' is not supported"));
    }

    [Theory]
    [InlineData("Orders", null, "the name must be")]
    [InlineData("openid", null, "reserved by ReusableAuth")]
    [InlineData(OidcConstants.PermissionsScope, null, "reserved by ReusableAuth")]
    [InlineData("orders.api", "Orders API", "the audience must be")]
    [InlineData("orders.api", OidcConstants.ApiAudience, "reserved for the ReusableAuth management API")]
    public void InvalidApiScopes_AreReported(string scope, string? audience, string expected)
    {
        var options = new OidcClientRegistrationOptions();
        options.ApiScopes[scope] = new OidcApiScopeDefinition { Audience = audience };

        Assert.Contains(OidcClientRules.ValidateApiScopes(options), error => error.Contains(expected));
    }

    [Fact]
    public void ApiScopes_MayShareAnAudience_WhichDefaultsToTheScopeName()
    {
        var options = new OidcClientRegistrationOptions();
        options.ApiScopes["orders.read"] = new OidcApiScopeDefinition { Audience = "orders-api" };
        options.ApiScopes["orders.write"] = new OidcApiScopeDefinition { Audience = "orders-api" };
        options.ApiScopes["billing"] = new OidcApiScopeDefinition();

        Assert.Empty(OidcClientRules.ValidateApiScopes(options));
        Assert.Equal("orders-api", options.AudienceOf("orders.write"));
        Assert.Equal("billing", options.AudienceOf("billing"));
    }

    [Fact]
    public void RefreshTokensAndOfflineAccess_GoTogether()
    {
        var withoutScope = Spa();
        withoutScope.Scopes.Remove("offline_access");
        var withoutGrant = Spa();
        withoutGrant.GrantTypes.Remove(ClientGrantType.RefreshToken);

        Assert.NotEmpty(OidcClientRules.Validate("spa-app", withoutScope));
        Assert.NotEmpty(OidcClientRules.Validate("spa-app", withoutGrant));
    }

    [Theory]
    [InlineData("https://app.example.com/callback", true)]
    [InlineData("https://app.example.com:8443/auth/callback?tenant=a", true)]
    [InlineData("http://localhost:5173/callback", true)]
    [InlineData("http://127.0.0.1:7000/callback", true)]
    [InlineData("com.example.mobile:/oauth2redirect", true)]
    [InlineData("http://app.example.com/callback", false)]
    [InlineData("https://*.example.com/callback", false)]
    [InlineData("https://app.example.com/callback#fragment", false)]
    [InlineData("https://user:pass@app.example.com/callback", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("myapp:/callback", false)]
    [InlineData("/relative/callback", false)]
    [InlineData("", false)]
    public void RedirectUris_MustBeExactAndSafe(string uri, bool allowed) =>
        Assert.Equal(allowed, OidcClientRules.IsAllowedRedirectUri(uri));

    [Fact]
    public void PublicCodeClient_GetsPkceAndOnlyTheItsPermissions()
    {
        var descriptor = OidcClientRules.ToDescriptor("spa-app", Spa());

        Assert.Equal(ClientTypes.Public, descriptor.ClientType);
        Assert.Null(descriptor.ClientSecret);
        Assert.Contains(Requirements.Features.ProofKeyForCodeExchange, descriptor.Requirements);
        Assert.Contains(Permissions.GrantTypes.AuthorizationCode, descriptor.Permissions);
        Assert.Contains(Permissions.GrantTypes.RefreshToken, descriptor.Permissions);
        Assert.Contains(Permissions.Prefixes.Scope + OidcConstants.ApiScope, descriptor.Permissions);
        Assert.DoesNotContain(Permissions.GrantTypes.ClientCredentials, descriptor.Permissions);
        Assert.DoesNotContain(Permissions.Endpoints.Introspection, descriptor.Permissions);
        Assert.DoesNotContain(Permissions.Prefixes.Scope + "email", descriptor.Permissions);
        Assert.Equal([new Uri("https://app.example.com/callback")], descriptor.RedirectUris);
    }

    [Fact]
    public void ServiceClient_CannotUseTheBrowserFlow()
    {
        var descriptor = OidcClientRules.ToDescriptor("svc-app", Service());

        Assert.Equal(ClientTypes.Confidential, descriptor.ClientType);
        Assert.NotNull(descriptor.ClientSecret);
        Assert.Contains(Permissions.GrantTypes.ClientCredentials, descriptor.Permissions);
        Assert.DoesNotContain(Permissions.Endpoints.Authorization, descriptor.Permissions);
        Assert.DoesNotContain(Permissions.ResponseTypes.Code, descriptor.Permissions);
        Assert.Empty(descriptor.RedirectUris);
    }
}
