using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.API.Extensions;
using ReusableAuth.Application.Features.Authentication;
using ReusableAuth.Application.Features.Authentication.DTOs;
using ReusableAuth.Application.Features.Sessions.DTOs;
using ReusableAuth.Application.Features.Users.Queries;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.Identity;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Authentication;

[Collection(ApiCollection.Name)]
public sealed class LoginAndSessionTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Login_SetsHardenedSessionCookieAndAuthenticatesRequests()
    {
        var (email, userId) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();

        var login = await client.LoginAsync(email);

        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        var body = await login.ReadApiAsync<LoginResponse>();
        Assert.Equal(userId, body.Data!.UserId);

        var cookie = Assert.Single(login.Headers.GetValues("Set-Cookie"), c => c.StartsWith(AuthenticationExtensions.SessionCookieName));
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("path=/", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("expires=", cookie, StringComparison.OrdinalIgnoreCase);

        var me = await client.GetAsync("/api/v1/users/me", Ct);
        Assert.Equal(HttpStatusCode.OK, me.StatusCode);
        var profile = (await me.ReadApiAsync<CurrentUserDto>()).Data!;
        Assert.Equal(email, profile.Email);
        Assert.Equal([SystemRoles.Default], profile.Roles);
        Assert.NotNull(profile.LastLoginAtUtc);
    }

    [Fact]
    public async Task Login_RememberMe_IssuesPersistentCookie()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();

        var login = await client.LoginAsync(email, rememberMe: true);

        var cookie = Assert.Single(login.Headers.GetValues("Set-Cookie"), c => c.StartsWith(AuthenticationExtensions.SessionCookieName));
        Assert.Contains("expires=", cookie, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Login_UnknownEmailAndWrongPassword_GetIdenticalResponses()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();

        var unknown = await client.LoginAsync(AuthApi.NewEmail());
        var wrong = await client.LoginAsync(email, "Wr0ng!Passw0rd#");

        Assert.Equal(HttpStatusCode.Unauthorized, unknown.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, wrong.StatusCode);
        Assert.Equal(AuthMessages.InvalidCredentials, (await unknown.ReadApiAsync<object>()).Message);
        Assert.Equal(AuthMessages.InvalidCredentials, (await wrong.ReadApiAsync<object>()).Message);
        Assert.False(unknown.Headers.Contains("Set-Cookie"));
    }

    [Fact]
    public async Task Login_UnverifiedEmail_IsForbiddenOnlyWithCorrectPassword()
    {
        using var client = factory.CreateBrowserClient();
        var email = AuthApi.NewEmail();
        await client.RegisterAsync(email);

        var wrongPassword = await client.LoginAsync(email, "Wr0ng!Passw0rd#");
        var rightPassword = await client.LoginAsync(email);

        Assert.Equal(HttpStatusCode.Unauthorized, wrongPassword.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, rightPassword.StatusCode);
        Assert.Equal(AuthMessages.EmailNotVerified, (await rightPassword.ReadApiAsync<object>()).Message);
    }

    [Fact]
    public async Task Login_DisabledAccount_IsForbidden()
    {
        var (email, userId) = await factory.CreateVerifiedUserAsync();
        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var user = (await users.FindByIdAsync(userId.ToString()))!;
            user.Status = AccountStatus.Disabled;
            await users.UpdateAsync(user);
        }

        using var client = factory.CreateBrowserClient();
        var login = await client.LoginAsync(email);

        Assert.Equal(HttpStatusCode.Forbidden, login.StatusCode);
        Assert.Equal(AuthMessages.AccountDisabled, (await login.ReadApiAsync<object>()).Message);
    }

    [Fact]
    public async Task Login_LockedOutAfterFiveFailures_RejectsEvenCorrectPasswordWithGenericMessage()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();

        for (var i = 0; i < 5; i++)
        {
            await client.LoginAsync(email, "Wr0ng!Passw0rd#");
        }

        var correct = await client.LoginAsync(email);

        Assert.Equal(HttpStatusCode.Unauthorized, correct.StatusCode);
        Assert.Equal(AuthMessages.InvalidCredentials, (await correct.ReadApiAsync<object>()).Message);
    }

    [Fact]
    public async Task ProtectedEndpoints_WithoutSession_Return401Envelope()
    {
        using var client = factory.CreateBrowserClient();

        foreach (var path in new[] { "/api/v1/users/me", "/api/v1/sessions" })
        {
            var response = await client.GetAsync(path, Ct);

            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
            var body = await response.ReadApiAsync<object>();
            Assert.False(body.Success);
        }

        var logout = await client.PostAsync("/api/v1/auth/logout");
        Assert.Equal(HttpStatusCode.Unauthorized, logout.StatusCode);
    }

    [Fact]
    public async Task Logout_RevokesSessionSoReplayedCookieIsRejected()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var raw = factory.CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = false,
            AllowAutoRedirect = false,
        });

        // Keep a copy of the cookie, as an attacker who stole it would.
        var login = await raw.LoginAsync(email);
        var cookie = login.Headers.GetValues("Set-Cookie")
            .Single(c => c.StartsWith(AuthenticationExtensions.SessionCookieName))
            .Split(';')[0];

        Assert.Equal(HttpStatusCode.OK, (await SendWithCookieAsync(raw, HttpMethod.Get, "/api/v1/users/me", cookie)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendWithCookieAsync(raw, HttpMethod.Post, "/api/v1/auth/logout", cookie)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await SendWithCookieAsync(raw, HttpMethod.Get, "/api/v1/users/me", cookie)).StatusCode);
    }

    [Fact]
    public async Task Sessions_ListMarksCurrentAndRevokeOthersSignsOutOtherDevice()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var laptop = factory.CreateBrowserClient();
        using var phone = factory.CreateBrowserClient();
        await laptop.LoginAsync(email);
        await phone.LoginAsync(email);

        var list = (await (await laptop.GetAsync("/api/v1/sessions", Ct)).ReadApiAsync<List<SessionDto>>()).Data!;
        Assert.Equal(2, list.Count);
        Assert.Single(list, s => s.IsCurrent);

        var revoke = await laptop.PostAsync("/api/v1/sessions/revoke-others");
        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);

        Assert.Equal(HttpStatusCode.OK, (await laptop.GetAsync("/api/v1/users/me", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.GetAsync("/api/v1/users/me", Ct)).StatusCode);
    }

    [Fact]
    public async Task Sessions_RevokeSpecificSession_AndCannotRevokeAnotherUsersSession()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var laptop = factory.CreateBrowserClient();
        using var phone = factory.CreateBrowserClient();
        await laptop.LoginAsync(email);
        var phoneSession = (await (await phone.LoginAsync(email)).ReadApiAsync<LoginResponse>()).Data!.SessionId;

        var (stranger, _, _) = await factory.SignedInUserAsync();
        using var _ = stranger;

        var foreign = await stranger.DeleteAsync($"/api/v1/sessions/{phoneSession}", Ct);
        Assert.Equal(HttpStatusCode.NotFound, foreign.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await phone.GetAsync("/api/v1/users/me", Ct)).StatusCode);

        var own = await laptop.DeleteAsync($"/api/v1/sessions/{phoneSession}", Ct);
        Assert.Equal(HttpStatusCode.OK, own.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.GetAsync("/api/v1/users/me", Ct)).StatusCode);
    }

    private static async Task<HttpResponseMessage> SendWithCookieAsync(HttpClient client, HttpMethod method, string path, string cookie)
    {
        using var request = new HttpRequestMessage(method, path);
        request.Headers.Add("Cookie", cookie);
        if (method == HttpMethod.Post)
        {
            request.Content = JsonContent.Create(new { });
        }

        return await client.SendAsync(request, Ct);
    }
}
