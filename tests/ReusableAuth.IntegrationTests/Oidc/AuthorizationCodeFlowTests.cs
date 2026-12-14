using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Users.Queries;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Oidc;

[Collection(ApiCollection.Name)]
public sealed class AuthorizationCodeFlowTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task CodeFlowWithPkce_IssuesTokensAnExternalClientCanValidate()
    {
        var (browser, userId, email, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;

        Assert.NotNull(tokens.RefreshToken);

        var idToken = await browser.ValidateJwtAsync(tokens.IdToken!, TestClients.Spa);
        Assert.True(idToken.IsValid, idToken.Exception?.Message);
        var idClaims = idToken.Claims;
        Assert.Equal(userId.ToString(), idClaims["sub"]);
        Assert.Equal("test-nonce", idClaims["nonce"]);
        Assert.Equal(email, idClaims["email"]);
        Assert.True(idClaims.ContainsKey("sid"));
        Assert.True(idClaims.ContainsKey("auth_time"));

        // A plain signed JWT (not encrypted) for the management API audience.
        var accessToken = new JsonWebToken(tokens.AccessToken);
        Assert.Equal("RS256", accessToken.Alg);
        var access = await browser.ValidateJwtAsync(tokens.AccessToken!, "reusableauth-api");
        Assert.True(access.IsValid, access.Exception?.Message);
        Assert.Equal(idClaims["sid"], access.Claims["sid"]);
        Assert.Equal(TestClients.Spa, access.Claims["client_id"]);
    }

    [Fact]
    public async Task AuthorizationResponse_IdentifiesTheIssuer()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;

        var response = await browser.GetAsync(
            OidcApi.AuthorizeUrl(TestClients.Spa, TestClients.SpaRedirectUri, "openid", Pkce.Create()), Ct);

        // RFC 9207: lets the client detect mix-up attacks.
        Assert.Equal("https://localhost/", response.RedirectParameters(TestClients.SpaRedirectUri)["iss"]);
    }

    [Fact]
    public async Task AccessToken_AuthenticatesTheManagementApi()
    {
        var (browser, userId, _, tokens) = await factory.SignInWithCodeFlowAsync();
        browser.Dispose();
        using var api = factory.CreateBrowserClient();

        var response = await api.GetWithTokenAsync("/api/v1/users/me", tokens.AccessToken!);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.ReadApiAsync<CurrentUserDto>();
        Assert.Equal(userId, body.Data!.Id);
    }

    [Fact]
    public async Task UserInfo_ReturnsClaimsAllowedByTheGrantedScopes()
    {
        var (browser, userId, email, tokens) = await factory.SignInWithCodeFlowAsync("openid email");
        using var cleanup = browser;

        var response = await browser.GetWithTokenAsync("/connect/userinfo", tokens.AccessToken!);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var claims = await response.Content.ReadFromJsonAsync<JsonElement>(Ct);
        Assert.Equal(userId.ToString(), claims.GetProperty("sub").GetString());
        Assert.Equal(email, claims.GetProperty("email").GetString());
        Assert.False(claims.TryGetProperty("name", out _), "profile was not granted");
        Assert.False(claims.TryGetProperty("role", out _), "roles was not granted");
    }

    [Fact]
    public async Task TokenWithoutApiScope_IsRejectedByTheManagementApi()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync("openid profile");
        using var cleanup = browser;

        var response = await browser.GetWithTokenAsync("/api/v1/users/me", tokens.AccessToken!);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.False((await response.ReadApiAsync<object>()).Success);
    }

    [Fact]
    public async Task ForgedBearerToken_IsRejected()
    {
        using var api = factory.CreateBrowserClient();

        var response = await api.GetWithTokenAsync("/api/v1/users/me", "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task NotSignedIn_RedirectsToHostedLoginPage()
    {
        using var browser = factory.CreateBrowserClient();
        var url = OidcApi.AuthorizeUrl(TestClients.Spa, TestClients.SpaRedirectUri, "openid", Pkce.Create());

        var response = await browser.GetAsync(url, Ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!.ToString();
        Assert.StartsWith("/account/login?returnUrl=", location);
        Assert.Contains(Uri.EscapeDataString("/connect/authorize?"), location);
    }

    [Fact]
    public async Task PromptNone_WhenNotSignedIn_ReturnsLoginRequired()
    {
        using var browser = factory.CreateBrowserClient();
        var url = OidcApi.AuthorizeUrl(TestClients.Spa, TestClients.SpaRedirectUri, "openid", Pkce.Create(),
            extra: new Dictionary<string, string?> { ["prompt"] = "none" });

        var parameters = (await browser.GetAsync(url, Ct)).RedirectParameters(TestClients.SpaRedirectUri);

        Assert.Equal("login_required", parameters["error"]);
        Assert.Equal("test-state", parameters["state"]);
    }

    [Fact]
    public async Task PromptLogin_SendsASignedInUserBackToTheLoginPage()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;
        var url = OidcApi.AuthorizeUrl(TestClients.Spa, TestClients.SpaRedirectUri, "openid", Pkce.Create(),
            extra: new Dictionary<string, string?> { ["prompt"] = "login" });

        var response = await browser.GetAsync(url, Ct);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = Uri.UnescapeDataString(response.Headers.Location!.ToString());
        Assert.StartsWith("/account/login?returnUrl=", location);
        Assert.DoesNotContain("prompt=login", location);
    }

    [Fact]
    public async Task MissingPkce_IsRejected()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;

        var url = OidcApi.AuthorizeUrl(TestClients.Spa, TestClients.SpaRedirectUri, "openid", pkce: null);
        var error = await (await browser.GetAsync(url, Ct)).AuthorizationErrorAsync(TestClients.SpaRedirectUri);

        Assert.Equal("invalid_request", error);
    }

    [Fact]
    public async Task PlainPkceMethod_IsRejected()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;
        var pkce = Pkce.Create();

        var url = OidcApi.AuthorizeUrl(TestClients.Spa, TestClients.SpaRedirectUri, "openid", pkce: null,
            extra: new Dictionary<string, string?> { ["code_challenge"] = pkce.Verifier, ["code_challenge_method"] = "plain" });
        var error = await (await browser.GetAsync(url, Ct)).AuthorizationErrorAsync(TestClients.SpaRedirectUri);

        Assert.Equal("invalid_request", error);
    }

    [Theory]
    [InlineData("https://spa.example.test/callback/extra")]
    [InlineData("https://spa.example.test/callback?x=1")]
    [InlineData("https://evil.example.test/callback")]
    [InlineData("https://SPA.example.test/callback")]
    public async Task UnregisteredRedirectUri_IsNeverRedirectedTo(string redirectUri)
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;

        var response = await browser.GetAsync(
            OidcApi.AuthorizeUrl(TestClients.Spa, redirectUri, "openid", Pkce.Create()), Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task UnknownClient_IsRejectedWithoutRedirect()
    {
        using var browser = factory.CreateBrowserClient();

        var response = await browser.GetAsync(
            OidcApi.AuthorizeUrl("no-such-client", TestClients.SpaRedirectUri, "openid", Pkce.Create()), Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task ScopeTheClientMayNotUse_IsRejected()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;

        var url = OidcApi.AuthorizeUrl(TestClients.Consent, TestClients.ConsentRedirectUri, "openid reusableauth.api", Pkce.Create());
        var error = await (await browser.GetAsync(url, Ct)).AuthorizationErrorAsync(TestClients.ConsentRedirectUri);

        Assert.Contains(error, new[] { "invalid_scope", "invalid_request" });
    }

    [Theory]
    [InlineData("token")]
    [InlineData("id_token")]
    [InlineData("code id_token")]
    public async Task ImplicitAndHybridFlows_AreNotSupported(string responseType)
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;

        var url = OidcApi.AuthorizeUrl(TestClients.Spa, TestClients.SpaRedirectUri, "openid", Pkce.Create(),
            extra: new Dictionary<string, string?> { ["response_type"] = responseType });
        var response = await browser.GetAsync(url, Ct);

        var location = response.Headers.Location?.ToString() ?? string.Empty;
        Assert.DoesNotContain("access_token=", location);
        Assert.DoesNotContain("id_token=", location);
        Assert.DoesNotContain("code=", location);
    }

    [Fact]
    public async Task WrongCodeVerifier_IsRejected()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;
        var pkce = Pkce.Create();
        var code = await browser.GetCodeAsync(TestClients.Spa, TestClients.SpaRedirectUri, "openid", pkce);

        var tokens = await browser.RedeemCodeAsync(TestClients.Spa, code, TestClients.SpaRedirectUri, Pkce.Create().Verifier);

        Assert.Equal("invalid_grant", tokens.Error);
        Assert.Null(tokens.AccessToken);
    }

    [Fact]
    public async Task Code_CanBeRedeemedOnlyOnce()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;
        var pkce = Pkce.Create();
        var code = await browser.GetCodeAsync(TestClients.Spa, TestClients.SpaRedirectUri, TestClients.SpaScopes, pkce);

        var first = await browser.RedeemCodeAsync(TestClients.Spa, code, TestClients.SpaRedirectUri, pkce.Verifier);
        var second = await browser.RedeemCodeAsync(TestClients.Spa, code, TestClients.SpaRedirectUri, pkce.Verifier);

        Assert.NotNull(first.AccessToken);
        Assert.Equal("invalid_grant", second.Error);

        // Replaying a code is treated as theft: the tokens it produced are revoked as well.
        var refresh = await browser.RefreshAsync(TestClients.Spa, first.RefreshToken!);
        Assert.Equal("invalid_grant", refresh.Error);
    }

    [Fact]
    public async Task CodeIssuedToOneClient_CannotBeRedeemedByAnother()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;
        var pkce = Pkce.Create();
        var code = await browser.GetCodeAsync(TestClients.Spa, TestClients.SpaRedirectUri, "openid", pkce);

        var tokens = await browser.RedeemCodeAsync(TestClients.Consent, code, TestClients.SpaRedirectUri, pkce.Verifier);

        Assert.NotNull(tokens.Error);
        Assert.Null(tokens.AccessToken);
    }

    [Fact]
    public async Task PasswordGrant_IsNotSupported()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();

        var tokens = await client.TokenRequestAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "password",
            ["client_id"] = TestClients.Spa,
            ["username"] = email,
            ["password"] = AuthApi.Password,
            ["scope"] = "openid",
        });

        Assert.Equal("unsupported_grant_type", tokens.Error);
        Assert.Null(tokens.AccessToken);
    }

    [Fact]
    public async Task UserLoggedOutBeforeRedeemingTheCode_GetsNoTokens()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;
        var pkce = Pkce.Create();
        var code = await browser.GetCodeAsync(TestClients.Spa, TestClients.SpaRedirectUri, "openid", pkce);

        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/api/v1/auth/logout")).StatusCode);
        var tokens = await browser.RedeemCodeAsync(TestClients.Spa, code, TestClients.SpaRedirectUri, pkce.Verifier);

        Assert.Equal("invalid_grant", tokens.Error);
    }
}
