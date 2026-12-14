using System.Net;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Oidc;

/// <summary>The identity provider's own HTML pages: login (reached from /connect/authorize) and RP-initiated logout.</summary>
[Collection(ApiCollection.Name)]
public sealed class HostedPagesTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static async Task<Dictionary<string, string>> LoginFormAsync(HttpClient browser, string url)
    {
        var page = await browser.GetAsync(url, Ct);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        Assert.Equal("DENY", page.Headers.GetValues("X-Frame-Options").Single());
        return OidcApi.FormFields(await page.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task HostedLogin_CompletesTheAuthorizationCodeFlow()
    {
        var (email, userId) = await factory.CreateVerifiedUserAsync();
        using var browser = factory.CreateBrowserClient();
        var pkce = Pkce.Create();

        // 1. The client application sends the browser to /connect/authorize; not signed in, so to the login page.
        var authorize = await browser.GetAsync(OidcApi.AuthorizeUrl(TestClients.Spa, TestClients.SpaRedirectUri, "openid", pkce), Ct);
        var form = await LoginFormAsync(browser, authorize.Headers.Location!.ToString());

        // 2. The user signs in on the hosted page and is sent back to the authorization request.
        form["Email"] = email;
        form["Password"] = AuthApi.Password;
        var login = await browser.PostFormAsync("/account/login", form);
        Assert.Equal(HttpStatusCode.Redirect, login.StatusCode);
        Assert.StartsWith("/connect/authorize?", login.Headers.Location!.ToString());

        // 3. Back at /connect/authorize the user is signed in, so the client receives a code.
        var parameters = (await browser.FollowAsync(login)).RedirectParameters(TestClients.SpaRedirectUri);
        var tokens = await browser.RedeemCodeAsync(TestClients.Spa, parameters["code"], TestClients.SpaRedirectUri, pkce.Verifier);

        var idToken = await browser.ValidateJwtAsync(tokens.IdToken!, TestClients.Spa);
        Assert.Equal(userId.ToString(), idToken.Claims["sub"]);
    }

    [Fact]
    public async Task HostedLogin_WrongPassword_ShowsAGenericError()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var browser = factory.CreateBrowserClient();
        var form = await LoginFormAsync(browser, "/account/login");

        form["Email"] = email;
        form["Password"] = "Wr0ng!Password#";
        var response = await browser.PostFormAsync("/account/login", form);
        var unknown = await browser.PostFormAsync("/account/login",
            new Dictionary<string, string>(form) { ["Email"] = AuthApi.NewEmail(), ["__RequestVerificationToken"] = form["__RequestVerificationToken"] });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("Invalid email or password.", await response.Content.ReadAsStringAsync(Ct));
        Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);
        Assert.Contains("Invalid email or password.", await unknown.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task HostedLogin_WithoutAntiforgeryToken_IsRejected()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var browser = factory.CreateBrowserClient();

        var response = await browser.PostFormAsync("/account/login", new Dictionary<string, string>
        {
            ["Email"] = email,
            ["Password"] = AuthApi.Password,
        });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/api/v1/users/me", Ct)).StatusCode);
    }

    [Theory]
    [InlineData("https://evil.example.test/")]
    [InlineData("//evil.example.test/")]
    [InlineData("/\\evil.example.test/")]
    public async Task HostedLogin_IgnoresNonLocalReturnUrls(string returnUrl)
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var browser = factory.CreateBrowserClient();
        var form = await LoginFormAsync(browser, "/account/login");

        form["Email"] = email;
        form["Password"] = AuthApi.Password;
        form["ReturnUrl"] = returnUrl;
        var response = await browser.PostFormAsync("/account/login", form);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("/account/signed-in", response.Headers.Location!.ToString());
    }

    [Fact]
    public async Task EndSession_AsksForConfirmationThenSignsOutAndReturnsToTheClient()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;
        var url = $"/connect/logout?client_id={TestClients.Spa}&id_token_hint={tokens.IdToken}" +
                  $"&post_logout_redirect_uri={Uri.EscapeDataString(TestClients.SpaPostLogoutRedirectUri)}&state=bye";

        var confirm = await browser.GetAsync(url, Ct);
        Assert.Equal(HttpStatusCode.OK, confirm.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/api/v1/users/me", Ct)).StatusCode);

        var fields = OidcApi.FormFields(await confirm.Content.ReadAsStringAsync(Ct));
        fields["submit.Logout"] = "logout";
        var signedOut = await browser.PostFormAsync("/connect/logout", fields);

        Assert.Equal("bye", signedOut.RedirectParameters(TestClients.SpaPostLogoutRedirectUri)["state"]);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/api/v1/users/me", Ct)).StatusCode);
        Assert.Equal("invalid_grant", (await browser.RefreshAsync(TestClients.Spa, tokens.RefreshToken!)).Error);
    }

    [Fact]
    public async Task EndSession_WithoutConfirmation_KeepsTheUserSignedIn()
    {
        var (browser, _, _, _) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;

        // A cross-site POST cannot carry the antiforgery token, so it cannot sign the user out.
        var forged = await browser.PostFormAsync("/connect/logout", new Dictionary<string, string> { ["submit.Logout"] = "logout" });

        Assert.Equal(HttpStatusCode.BadRequest, forged.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/api/v1/users/me", Ct)).StatusCode);
    }

    [Fact]
    public async Task EndSession_UnregisteredPostLogoutRedirectUri_IsRejected()
    {
        using var browser = factory.CreateBrowserClient();

        var response = await browser.GetAsync(
            $"/connect/logout?client_id={TestClients.Spa}&post_logout_redirect_uri={Uri.EscapeDataString("https://evil.example.test/")}", Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task EndSession_WhenAlreadySignedOut_RedirectsStraightBack()
    {
        using var browser = factory.CreateBrowserClient();

        var response = await browser.GetAsync(
            $"/connect/logout?client_id={TestClients.Spa}&post_logout_redirect_uri={Uri.EscapeDataString(TestClients.SpaPostLogoutRedirectUri)}&state=s", Ct);

        Assert.Equal("s", response.RedirectParameters(TestClients.SpaPostLogoutRedirectUri)["state"]);
    }
}
