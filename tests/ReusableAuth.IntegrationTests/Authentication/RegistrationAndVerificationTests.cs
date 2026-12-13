using System.Net;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Application.Features.Authentication;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Infrastructure.Identity;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Authentication;

[Collection(ApiCollection.Name)]
public sealed class RegistrationAndVerificationTests(ReusableAuthApiFactory factory)
{
    [Fact]
    public async Task Register_CreatesUnverifiedUserWithDefaultRoleAndSendsVerificationEmail()
    {
        using var client = factory.CreateBrowserClient();
        var email = AuthApi.NewEmail();

        var response = await client.RegisterAsync(email);

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        var body = await response.ReadApiAsync<object>();
        Assert.True(body.Success);
        Assert.Equal(AuthMessages.RegistrationAccepted, body.Message);

        var (userId, _) = factory.Emails.LatestLink(email, AuthApi.VerifySubject);
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = await users.FindByIdAsync(userId.ToString());
        Assert.NotNull(user);
        Assert.False(user.EmailConfirmed);
        Assert.Equal([SystemRoles.Default], await users.GetRolesAsync(user));
    }

    [Fact]
    public async Task Register_ExistingEmail_ReturnsSameResponseAndNotifiesOwner()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();

        var response = await client.RegisterAsync(email.ToUpperInvariant());

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.Equal(AuthMessages.RegistrationAccepted, (await response.ReadApiAsync<object>()).Message);
        Assert.Contains(factory.Emails.To(email), m => m.Subject.Contains("tried to register"));
    }

    [Fact]
    public async Task Register_CannotAssignRolesThroughExtraFields()
    {
        using var client = factory.CreateBrowserClient();
        var email = AuthApi.NewEmail();

        var response = await client.PostAsync("/api/v1/auth/register",
            new { email, password = AuthApi.Password, roles = new[] { SystemRoles.SuperAdmin }, role = SystemRoles.Admin });

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        var (userId, _) = factory.Emails.LatestLink(email, AuthApi.VerifySubject);
        await using var scope = factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        Assert.Equal([SystemRoles.Default], await users.GetRolesAsync((await users.FindByIdAsync(userId.ToString()))!));
    }

    [Theory]
    [InlineData("not-an-email", AuthApi.Password, "email")]
    [InlineData("valid@example.test", "weak", "password")]
    public async Task Register_InvalidInput_Returns400WithFieldErrors(string email, string password, string field)
    {
        using var client = factory.CreateBrowserClient();

        var response = await client.RegisterAsync(email, password);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = await response.ReadApiAsync<object>();
        Assert.False(body.Success);
        Assert.Contains(body.Errors!, e => e.Field == field);
    }

    [Fact]
    public async Task Register_WeakPasswordForExistingEmail_IsRejectedLikeForNewEmail()
    {
        var (email, _) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();

        var response = await client.RegisterAsync(email, "weak");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains((await response.ReadApiAsync<object>()).Errors!, e => e.Field == "password");
    }

    [Fact]
    public async Task VerifyEmail_TokenWorksOnceOnly()
    {
        using var client = factory.CreateBrowserClient();
        var email = AuthApi.NewEmail();
        await client.RegisterAsync(email);
        var (userId, token) = factory.Emails.LatestLink(email, AuthApi.VerifySubject);

        var first = await client.PostAsync("/api/v1/auth/verify-email", new { userId, token });
        var second = await client.PostAsync("/api/v1/auth/verify-email", new { userId, token });

        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, second.StatusCode);
        Assert.Contains((await second.ReadApiAsync<object>()).Errors!, e => e.Message == AuthMessages.InvalidVerificationLink);
    }

    [Theory]
    [InlineData("tampered")]
    [InlineData("%%%not-base64%%%")]
    public async Task VerifyEmail_InvalidToken_Returns400(string token)
    {
        using var client = factory.CreateBrowserClient();
        var email = AuthApi.NewEmail();
        await client.RegisterAsync(email);
        var (userId, _) = factory.Emails.LatestLink(email, AuthApi.VerifySubject);

        var response = await client.PostAsync("/api/v1/auth/verify-email", new { userId, token });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task VerifyEmail_TokenForAnotherUser_IsRejected()
    {
        using var client = factory.CreateBrowserClient();
        var first = AuthApi.NewEmail();
        var second = AuthApi.NewEmail();
        await client.RegisterAsync(first);
        await client.RegisterAsync(second);
        var (_, firstToken) = factory.Emails.LatestLink(first, AuthApi.VerifySubject);
        var (secondUserId, _) = factory.Emails.LatestLink(second, AuthApi.VerifySubject);

        var response = await client.PostAsync("/api/v1/auth/verify-email", new { userId = secondUserId, token = firstToken });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task ResendVerification_IsThrottledPerAccountAndSilentForUnknownEmails()
    {
        using var client = factory.CreateBrowserClient();
        var email = AuthApi.NewEmail();
        await client.RegisterAsync(email);

        // Registration just sent one; the cooldown suppresses an immediate resend.
        var resend = await client.PostAsync("/api/v1/auth/resend-verification", new { email });
        var unknown = await client.PostAsync("/api/v1/auth/resend-verification", new { email = AuthApi.NewEmail() });

        Assert.Equal(HttpStatusCode.Accepted, resend.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, unknown.StatusCode);
        Assert.Equal((await resend.ReadApiAsync<object>()).Message, (await unknown.ReadApiAsync<object>()).Message);
        Assert.Single(factory.Emails.To(email), m => m.Subject.Contains(AuthApi.VerifySubject));
    }
}
