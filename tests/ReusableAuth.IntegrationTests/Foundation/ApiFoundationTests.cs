using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Foundation;

[Collection(ApiCollection.Name)]
public sealed class ApiFoundationTests(ReusableAuthApiFactory factory)
{
    [Fact]
    public async Task HealthEndpoint_ReturnsHealthy()
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/health", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task SwaggerDocument_IsServedInDevelopment()
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/swagger/v1/swagger.json", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var document = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains("ReusableAuth API", document);
    }

    [Fact]
    public async Task SwaggerDocument_IsNotServedInProduction()
    {
        using var productionFactory = factory.AsProduction();
        using var client = productionFactory.CreateClient();

        var response = await client.GetAsync("/swagger/v1/swagger.json", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public void Production_RefusesToStartWithGeneratedSigningKeys()
    {
        // Everything else is configured for production; only the generated ("Ephemeral") keys are wrong.
        using var productionFactory = factory.AsProduction(new Dictionary<string, string?> { ["OpenIddict:Server:KeySource"] = "Ephemeral" });

        var exception = Assert.ThrowsAny<Exception>(() => productionFactory.CreateClient());

        Assert.Contains("KeySource", exception.ToString());
    }

    [Fact]
    public async Task UnknownRoute_Returns404WithStandardEnvelope()
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync("/api/v1/does-not-exist", TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<ApiResponse<object>>(TestContext.Current.CancellationToken);
        Assert.NotNull(body);
        Assert.False(body.Success);
        Assert.Equal("Not Found", body.Message);
    }
}
