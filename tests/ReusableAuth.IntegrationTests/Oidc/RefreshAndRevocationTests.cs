using System.Net;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Oidc;

[Collection(ApiCollection.Name)]
public sealed class RefreshAndRevocationTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Refresh_RotatesTheRefreshToken()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;

        var refreshed = await browser.RefreshAsync(TestClients.Spa, tokens.RefreshToken!);

        Assert.Equal(HttpStatusCode.OK, refreshed.StatusCode);
        Assert.NotNull(refreshed.AccessToken);
        Assert.NotNull(refreshed.RefreshToken);
        Assert.NotEqual(tokens.RefreshToken, refreshed.RefreshToken);
        Assert.Equal(HttpStatusCode.OK,
            (await browser.GetWithTokenAsync("/api/v1/users/me", refreshed.AccessToken!)).StatusCode);
    }

    [Fact]
    public async Task ReusedRefreshToken_RevokesTheWholeTokenChain()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;
        var rotated = await browser.RefreshAsync(TestClients.Spa, tokens.RefreshToken!);
        Assert.NotNull(rotated.RefreshToken);

        // Someone replays the old refresh token (for example, an attacker who copied it).
        var replay = await browser.RefreshAsync(TestClients.Spa, tokens.RefreshToken!);

        Assert.Equal("invalid_grant", replay.Error);
        // The legitimate holder's newer tokens are revoked too, so the stolen chain is dead either way.
        Assert.Equal("invalid_grant", (await browser.RefreshAsync(TestClients.Spa, rotated.RefreshToken!)).Error);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await browser.GetWithTokenAsync("/api/v1/users/me", rotated.AccessToken!)).StatusCode);
    }

    [Fact]
    public async Task RefreshToken_IsBoundToItsClient()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;

        var stolen = await browser.RefreshAsync(TestClients.Consent, tokens.RefreshToken!);

        Assert.NotNull(stolen.Error);
        Assert.Null(stolen.AccessToken);
    }

    [Fact]
    public async Task Logout_EndsEveryTokenOfTheSession()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;
        using var api = factory.CreateBrowserClient();

        Assert.Equal(HttpStatusCode.OK, (await browser.PostAsync("/api/v1/auth/logout")).StatusCode);

        Assert.Equal("invalid_grant", (await browser.RefreshAsync(TestClients.Spa, tokens.RefreshToken!)).Error);
        Assert.Equal(HttpStatusCode.Unauthorized, (await api.GetWithTokenAsync("/api/v1/users/me", tokens.AccessToken!)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await api.GetWithTokenAsync("/connect/userinfo", tokens.AccessToken!)).StatusCode);
    }

    [Fact]
    public async Task RevokingTheSessionElsewhere_EndsItsTokens()
    {
        var (browser, _, email, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;
        using var otherDevice = factory.CreateBrowserClient();
        Assert.Equal(HttpStatusCode.OK, (await otherDevice.LoginAsync(email)).StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await otherDevice.PostAsync("/api/v1/sessions/revoke-others")).StatusCode);

        Assert.Equal("invalid_grant", (await browser.RefreshAsync(TestClients.Spa, tokens.RefreshToken!)).Error);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await otherDevice.GetWithTokenAsync("/api/v1/users/me", tokens.AccessToken!)).StatusCode);
    }

    [Fact]
    public async Task BearerLogout_EndsTheSessionTheTokenBelongsTo()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;
        using var api = factory.CreateBrowserClient();

        var logout = await api.SendAsync(
            new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/logout") { Content = JsonContent.Empty }
                .WithBearer(tokens.AccessToken!), Ct);

        Assert.Equal(HttpStatusCode.OK, logout.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await browser.GetAsync("/api/v1/users/me", Ct)).StatusCode);
    }

    [Fact]
    public async Task RevocationEndpoint_RevokesARefreshToken()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;

        var revoke = await browser.PostFormAsync("/connect/revoke", new Dictionary<string, string>
        {
            ["client_id"] = TestClients.Spa,
            ["token"] = tokens.RefreshToken!,
            ["token_type_hint"] = "refresh_token",
        });

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.Equal("invalid_grant", (await browser.RefreshAsync(TestClients.Spa, tokens.RefreshToken!)).Error);
    }

    [Fact]
    public async Task RevocationEndpoint_RevokesAnAccessTokenImmediately()
    {
        var (browser, _, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;

        var revoke = await browser.PostFormAsync("/connect/revoke", new Dictionary<string, string>
        {
            ["client_id"] = TestClients.Spa,
            ["token"] = tokens.AccessToken!,
            ["token_type_hint"] = "access_token",
        });

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized,
            (await browser.GetWithTokenAsync("/api/v1/users/me", tokens.AccessToken!)).StatusCode);
    }
}

file static class JsonContent
{
    public static StringContent Empty => new("{}", System.Text.Encoding.UTF8, "application/json");
}
