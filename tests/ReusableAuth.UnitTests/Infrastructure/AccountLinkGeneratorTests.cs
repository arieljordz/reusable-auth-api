using Microsoft.AspNetCore.WebUtilities;
using ReusableAuth.Application.Common.Options;
using ReusableAuth.Infrastructure.Services;
using Options = Microsoft.Extensions.Options.Options;

namespace ReusableAuth.UnitTests.Infrastructure;

public sealed class AccountLinkGeneratorTests
{
    [Theory]
    [InlineData("https://app.example.test/verify", true)]
    [InlineData("http://localhost:5173/verify", true)]
    [InlineData("http://127.0.0.1/verify", true)]
    [InlineData("http://app.example.test/verify", false)]
    [InlineData("https://app.example.test/verify#x", false)]
    [InlineData("/verify", false)]
    [InlineData("javascript:alert(1)", false)]
    [InlineData("", false)]
    public void IsAllowedUrl_RequiresAbsoluteHttpsExceptLoopback(string url, bool expected) =>
        Assert.Equal(expected, AccountLinkGenerator.IsAllowedUrl(url));

    [Fact]
    public void Links_CarryEscapedUserIdAndToken()
    {
        var generator = new AccountLinkGenerator(Options.Create(new AccountOptions
        {
            EmailVerificationUrl = "https://app.example.test/verify?lang=en",
            PasswordResetUrl = "https://app.example.test/reset",
        }));
        var userId = Guid.NewGuid();

        var link = new Uri(generator.EmailVerification(userId, "a+b/c="));
        var query = QueryHelpers.ParseQuery(link.Query);

        Assert.Equal("en", query["lang"]);
        Assert.Equal(userId.ToString("D"), query["userId"]);
        Assert.Equal("a+b/c=", query["token"]);
        Assert.StartsWith("https://app.example.test/reset?", generator.PasswordReset(userId, "t"));
    }
}
