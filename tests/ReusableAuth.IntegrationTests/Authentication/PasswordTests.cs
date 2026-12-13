using System.Net;
using ReusableAuth.Application.Features.Authentication;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Authentication;

[Collection(ApiCollection.Name)]
public sealed class PasswordTests(ReusableAuthApiFactory factory)
{
    private const string NewPassword = "N3w!Passw0rd#xyz";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task ForgotPassword_SameResponseForUnknownUnverifiedAndVerifiedEmails_EmailOnlyToVerified()
    {
        var (verified, _) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();
        var unverified = AuthApi.NewEmail();
        await client.RegisterAsync(unverified);

        var responses = new List<HttpResponseMessage>();
        foreach (var email in new[] { verified, unverified, AuthApi.NewEmail() })
        {
            responses.Add(await client.PostAsync("/api/v1/auth/forgot-password", new { email }));
        }

        Assert.All(responses, r => Assert.Equal(HttpStatusCode.Accepted, r.StatusCode));
        var messages = new List<string>();
        foreach (var response in responses)
        {
            messages.Add((await response.ReadApiAsync<object>()).Message);
        }

        Assert.Single(messages.Distinct());
        Assert.Contains(factory.Emails.To(verified), m => m.Subject.Contains(AuthApi.ResetSubject));
        Assert.DoesNotContain(factory.Emails.To(unverified), m => m.Subject.Contains(AuthApi.ResetSubject));
    }

    [Fact]
    public async Task ResetPassword_ChangesPasswordRevokesSessionsAndTokenIsSingleUse()
    {
        var (signedIn, email, _) = await factory.SignedInUserAsync();
        using var _ = signedIn;
        using var client = factory.CreateBrowserClient();

        await client.PostAsync("/api/v1/auth/forgot-password", new { email });
        var (userId, token) = factory.Emails.LatestLink(email, AuthApi.ResetSubject);

        var reset = await client.PostAsync("/api/v1/auth/reset-password", new { userId, token, newPassword = NewPassword });
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);

        // Existing session is gone, the old password no longer works, the new one does.
        Assert.Equal(HttpStatusCode.Unauthorized, (await signedIn.GetAsync("/api/v1/users/me", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email, NewPassword)).StatusCode);

        var reuse = await client.PostAsync("/api/v1/auth/reset-password", new { userId, token, newPassword = "An0ther!Passw0rd#" });
        Assert.Equal(HttpStatusCode.BadRequest, reuse.StatusCode);
        Assert.Contains((await reuse.ReadApiAsync<object>()).Errors!, e => e.Message == AuthMessages.InvalidResetLink);
    }

    [Fact]
    public async Task ResetPassword_WeakPassword_Returns400OnNewPasswordAndKeepsToken()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();
        await client.PostAsync("/api/v1/auth/forgot-password", new { email });
        var (userId, token) = factory.Emails.LatestLink(email, AuthApi.ResetSubject);

        var weak = await client.PostAsync("/api/v1/auth/reset-password", new { userId, token, newPassword = "weakpassword" });
        Assert.Equal(HttpStatusCode.BadRequest, weak.StatusCode);
        Assert.Contains((await weak.ReadApiAsync<object>()).Errors!, e => e.Field == "newPassword");

        var retry = await client.PostAsync("/api/v1/auth/reset-password", new { userId, token, newPassword = NewPassword });
        Assert.Equal(HttpStatusCode.OK, retry.StatusCode);
    }

    [Fact]
    public async Task ResetPassword_ClearsLockout()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();
        for (var i = 0; i < 5; i++)
        {
            await client.LoginAsync(email, "Wr0ng!Passw0rd#");
        }

        await client.PostAsync("/api/v1/auth/forgot-password", new { email });
        var (userId, token) = factory.Emails.LatestLink(email, AuthApi.ResetSubject);
        await client.PostAsync("/api/v1/auth/reset-password", new { userId, token, newPassword = NewPassword });

        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email, NewPassword)).StatusCode);
    }

    [Fact]
    public async Task ChangePassword_WrongCurrentPassword_Returns400()
    {
        var (client, _, _) = await factory.SignedInUserAsync();
        using var _ = client;

        var response = await client.PostAsync("/api/v1/auth/change-password",
            new { currentPassword = "Wr0ng!Passw0rd#", newPassword = NewPassword });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains((await response.ReadApiAsync<object>()).Errors!, e => e.Field == "currentPassword");
    }

    [Fact]
    public async Task ChangePassword_KeepsCurrentSessionAndRevokesOthers()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var laptop = factory.CreateBrowserClient();
        using var phone = factory.CreateBrowserClient();
        await laptop.LoginAsync(email);
        await phone.LoginAsync(email);

        var change = await laptop.PostAsync("/api/v1/auth/change-password",
            new { currentPassword = AuthApi.Password, newPassword = NewPassword });

        Assert.Equal(HttpStatusCode.OK, change.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await laptop.GetAsync("/api/v1/users/me", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await phone.GetAsync("/api/v1/users/me", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await factory.CreateBrowserClient().LoginAsync(email, NewPassword)).StatusCode);
    }

    [Fact]
    public async Task ChangePassword_Anonymous_Returns401()
    {
        using var client = factory.CreateBrowserClient();

        var response = await client.PostAsync("/api/v1/auth/change-password",
            new { currentPassword = AuthApi.Password, newPassword = NewPassword });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
