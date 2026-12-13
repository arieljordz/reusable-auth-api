using System.Net;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Configuration;
using ReusableAuth.API.Extensions;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Authentication;

[Collection(ApiCollection.Name)]
public sealed class RateLimitingTests(ReusableAuthApiFactory factory)
{
    [Fact]
    public async Task AuthenticationEndpoints_Return429WithEnvelopeAndRetryAfter_WhenLimitExceeded()
    {
        using var limited = factory.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, configuration) =>
            configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["RateLimiting:Authentication:PermitLimit"] = "2",
                ["RateLimiting:Authentication:Window"] = "00:10:00",
            })));
        using var client = factory.CreateBrowserClient(limited);
        var email = AuthApi.NewEmail();

        var first = await client.LoginAsync(email);
        var second = await client.LoginAsync(email);
        var third = await client.LoginAsync(email);

        Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, second.StatusCode);
        Assert.Equal(HttpStatusCode.TooManyRequests, third.StatusCode);
        Assert.True(third.Headers.Contains("Retry-After"));
        var body = await third.ReadApiAsync<object>();
        Assert.False(body.Success);
        Assert.Equal(RateLimitingExtensions.RejectionMessage, body.Message);
    }
}
