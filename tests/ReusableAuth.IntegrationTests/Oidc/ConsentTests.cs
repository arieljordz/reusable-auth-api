using System.Net;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Oidc;

[Collection(ApiCollection.Name)]
public sealed class ConsentTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string ConsentUrl(Pkce pkce, string? prompt = null) =>
        OidcApi.AuthorizeUrl(TestClients.Consent, TestClients.ConsentRedirectUri, "openid email", pkce,
            extra: new Dictionary<string, string?> { ["prompt"] = prompt });

    [Fact]
    public async Task ExplicitConsentClient_ShowsAHardenedConsentPage()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;

        var response = await browser.GetAsync(ConsentUrl(Pkce.Create()), Ct);
        var html = await response.Content.ReadAsStringAsync(Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Consent Test App", html);
        Assert.Contains("See your email address", html);
        Assert.Equal("DENY", response.Headers.GetValues("X-Frame-Options").Single());
        Assert.Contains("frame-ancestors 'none'", response.Headers.GetValues("Content-Security-Policy").Single());
    }

    [Fact]
    public async Task AcceptingConsent_IssuesACodeAndIsRemembered()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;
        var pkce = Pkce.Create();
        var page = await (await browser.GetAsync(ConsentUrl(pkce), Ct)).Content.ReadAsStringAsync(Ct);

        var fields = OidcApi.FormFields(page);
        fields["submit.Accept"] = "accept";
        var accepted = await browser.PostFormAsync("/connect/authorize", fields);

        var parameters = accepted.RedirectParameters(TestClients.ConsentRedirectUri);
        var tokens = await browser.RedeemCodeAsync(TestClients.Consent, parameters["code"], TestClients.ConsentRedirectUri, pkce.Verifier);
        Assert.NotNull(tokens.IdToken);

        // Second time: no consent page.
        var again = await browser.GetAsync(ConsentUrl(Pkce.Create()), Ct);
        Assert.True(again.RedirectParameters(TestClients.ConsentRedirectUri).ContainsKey("code"));

        // prompt=consent asks again.
        var forced = await browser.GetAsync(ConsentUrl(Pkce.Create(), prompt: "consent"), Ct);
        Assert.Equal(HttpStatusCode.OK, forced.StatusCode);
    }

    [Fact]
    public async Task DenyingConsent_ReturnsAccessDenied()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;
        var page = await (await browser.GetAsync(ConsentUrl(Pkce.Create()), Ct)).Content.ReadAsStringAsync(Ct);

        var fields = OidcApi.FormFields(page);
        fields["submit.Deny"] = "deny";
        var denied = await browser.PostFormAsync("/connect/authorize", fields);

        var parameters = denied.RedirectParameters(TestClients.ConsentRedirectUri);
        Assert.Equal("access_denied", parameters["error"]);
        Assert.False(parameters.ContainsKey("code"));
    }

    [Fact]
    public async Task ConsentWithoutAntiforgeryToken_IsRejected()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;
        var page = await (await browser.GetAsync(ConsentUrl(Pkce.Create()), Ct)).Content.ReadAsStringAsync(Ct);

        // A forged cross-site form can copy the parameters but not the antiforgery token.
        var fields = OidcApi.FormFields(page, includeAntiforgery: false);
        fields["submit.Accept"] = "accept";
        var response = await browser.PostFormAsync("/connect/authorize", fields);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    [Fact]
    public async Task PromptNone_WhenConsentIsNeeded_ReturnsConsentRequired()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;

        var parameters = (await browser.GetAsync(ConsentUrl(Pkce.Create(), prompt: "none"), Ct))
            .RedirectParameters(TestClients.ConsentRedirectUri);

        Assert.Equal("consent_required", parameters["error"]);
    }

    [Fact]
    public async Task ExternalConsentClient_RefusesUsersWithoutAnAdministratorGrant()
    {
        var (browser, _, _) = await factory.SignedInUserAsync();
        using var cleanup = browser;

        var url = OidcApi.AuthorizeUrl(TestClients.External, TestClients.ExternalRedirectUri, "openid", Pkce.Create());
        var parameters = (await browser.GetAsync(url, Ct)).RedirectParameters(TestClients.ExternalRedirectUri);

        Assert.Equal("consent_required", parameters["error"]);
        Assert.False(parameters.ContainsKey("code"));
    }
}
