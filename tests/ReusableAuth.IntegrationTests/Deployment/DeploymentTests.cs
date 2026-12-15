using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using ReusableAuth.Domain.Constants;
using ReusableAuth.IntegrationTests.Infrastructure;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.IntegrationTests.Deployment;

/// <summary>Health probes, running behind a reverse proxy, and access tokens for other APIs.</summary>
[Collection(ApiCollection.Name)]
public sealed class DeploymentTests(ReusableAuthApiFactory factory)
{
    private const string TrustedProxy = "10.0.0.5";
    private const string RemoteIpHeader = "X-Test-Remote-Ip";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("/health/live")]
    [InlineData("/health/ready")]
    [InlineData("/health")]
    public async Task HealthProbes_AreAnonymousAndHealthy(string path)
    {
        using var client = factory.CreateClient();

        var response = await client.GetAsync(path, Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", await response.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task Readiness_FailsWithoutTheDatabase_WhileLivenessPasses()
    {
        using var unreachable = factory.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, configuration) =>
            configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                // Nothing listens on port 1, so the connection is refused at once.
                ["ConnectionStrings:DefaultConnection"] = "Server=tcp:127.0.0.1,1;Connect Timeout=2;TrustServerCertificate=True",
                ["Database:MaxRetryCount"] = "0",
            })));
        using var client = unreachable.CreateClient();

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health/live", Ct)).StatusCode);

        var ready = await client.GetAsync("/health/ready", Ct);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        Assert.Equal("Unhealthy", await ready.Content.ReadAsStringAsync(Ct));
    }

    [Fact]
    public async Task TrustedProxy_ForwardsTheClientIpToTheAuditLog()
    {
        using var proxied = BehindProxy();
        using var client = proxied.CreateClient();

        var marker = await FailedLoginAsync(client, connectingIp: TrustedProxy, forwardedFor: "203.0.113.7");

        Assert.Equal("203.0.113.7", await AuditedIpAsync(marker));
    }

    [Fact]
    public async Task UntrustedSender_CannotSpoofItsIp()
    {
        using var proxied = BehindProxy();
        using var client = proxied.CreateClient();

        var marker = await FailedLoginAsync(client, connectingIp: "198.51.100.20", forwardedFor: "203.0.113.7");

        Assert.Equal("198.51.100.20", await AuditedIpAsync(marker));
    }

    [Fact]
    public async Task TrustedProxy_TerminatingTls_LetsOpenIddictServeHttpsRequests()
    {
        using var proxied = BehindProxy();
        using var client = proxied.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("http://localhost") });

        var fromProxy = await DiscoveryAsync(client, TrustedProxy);
        Assert.Equal(HttpStatusCode.OK, fromProxy.StatusCode);
        var issuer = (await fromProxy.Content.ReadFromJsonAsync<JsonElement>(Ct)).GetProperty("issuer").GetString();
        Assert.StartsWith("https://", issuer);

        // Plain HTTP from anyone else is still refused by OpenIddict.
        Assert.Equal(HttpStatusCode.BadRequest, (await DiscoveryAsync(client, "198.51.100.20")).StatusCode);
    }

    [Fact]
    public void ProxySupport_RequiresValidTrustedAddresses()
    {
        using var misconfigured = factory.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, configuration) =>
            configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ReverseProxy:Enabled"] = "true",
                ["ReverseProxy:KnownNetworks:0"] = "not-a-network",
            })));

        var error = Assert.ThrowsAny<Exception>(() => misconfigured.CreateClient());

        Assert.Contains("ReverseProxy:KnownNetworks entry 'not-a-network'", error.ToString());
    }

    [Fact]
    public async Task ApiScope_IsAdvertisedAndGivesTokensTheApisAudience()
    {
        using var client = factory.CreateBrowserClient();
        var discovery = await client.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration", Ct);
        Assert.Contains(TestClients.OrdersApiScope,
            discovery.GetProperty("scopes_supported").EnumerateArray().Select(scope => scope.GetString()));

        var tokens = await client.TokenRequestAsync(ServiceTokenRequest(TestClients.OrdersApiScope));

        var token = new JsonWebToken(tokens.AccessToken);
        Assert.Equal([TestClients.OrdersApiAudience], token.Audiences);
        Assert.True((await client.ValidateJwtAsync(tokens.AccessToken!, TestClients.OrdersApiAudience)).IsValid);
    }

    [Fact]
    public async Task TokenForAnotherApi_IsRejectedByTheManagementApi()
    {
        using var client = factory.CreateBrowserClient();
        var tokens = await client.TokenRequestAsync(ServiceTokenRequest(TestClients.OrdersApiScope));

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetWithTokenAsync("/api/v1/roles", tokens.AccessToken!)).StatusCode);
    }

    [Fact]
    public async Task ClientManagement_AcceptsConfiguredApiScopesOnly()
    {
        var (admin, _) = await factory.SignedInWithPermissionsAsync(PlatformPermissions.ClientsCreate);
        using var cleanup = admin;

        object Service(string scope) => new
        {
            clientId = $"svc-{Guid.NewGuid():N}"[..20],
            clientType = "Confidential",
            grantTypes = new[] { "ClientCredentials" },
            scopes = new[] { scope },
        };

        Assert.Equal(HttpStatusCode.Created, (await admin.PostAsync("/api/v1/clients", Service(TestClients.OrdersApiScope))).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await admin.PostAsync("/api/v1/clients", Service("billing.api"))).StatusCode);
    }

    private static Dictionary<string, string> ServiceTokenRequest(string scope) => new()
    {
        ["grant_type"] = "client_credentials",
        ["client_id"] = TestClients.Service,
        ["client_secret"] = TestClients.ServiceSecret,
        ["scope"] = scope,
    };

    /// <summary>The API behind a reverse proxy at <see cref="TrustedProxy"/>; tests choose each request's connecting IP.</summary>
    private WebApplicationFactory<Program> BehindProxy() =>
        factory.WithWebHostBuilder(builder =>
        {
            builder.ConfigureAppConfiguration((_, configuration) =>
                configuration.AddInMemoryCollection(new Dictionary<string, string?>
                {
                    ["ReverseProxy:Enabled"] = "true",
                    ["ReverseProxy:KnownProxies:0"] = TrustedProxy,
                }));
            builder.ConfigureTestServices(services => services.AddSingleton<IStartupFilter, ConnectingIpStartupFilter>());
        });

    private static async Task<string> FailedLoginAsync(HttpClient client, string connectingIp, string forwardedFor)
    {
        var marker = $"proxy-test-{Guid.NewGuid():N}";
        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/v1/auth/login")
        {
            Content = JsonContent.Create(new { email = $"{marker}@example.test", password = "Wrong-password-1" }),
        };
        request.Headers.Add(RemoteIpHeader, connectingIp);
        request.Headers.Add("X-Forwarded-For", forwardedFor);
        request.Headers.UserAgent.ParseAdd(marker);

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.SendAsync(request, Ct)).StatusCode);
        return marker;
    }

    private async Task<string?> AuditedIpAsync(string userAgent)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var entry = await db.AuditLogs.SingleAsync(
            l => l.EventType == AuditEvents.LoginFailed && l.UserAgent == userAgent, Ct);
        return entry.IpAddress;
    }

    private static Task<HttpResponseMessage> DiscoveryAsync(HttpClient client, string connectingIp)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/.well-known/openid-configuration");
        request.Headers.Add(RemoteIpHeader, connectingIp);
        request.Headers.Add("X-Forwarded-Proto", "https");
        request.Headers.Add("X-Forwarded-For", "203.0.113.7");
        return client.SendAsync(request, Ct);
    }

    /// <summary>The in-memory test server has no TCP connection; this sets the connecting IP from a test header.</summary>
    private sealed class ConnectingIpStartupFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((context, nextMiddleware) =>
            {
                if (context.Request.Headers.TryGetValue(RemoteIpHeader, out var ip))
                {
                    context.Connection.RemoteIpAddress = IPAddress.Parse(ip.ToString());
                }

                return nextMiddleware(context);
            });
            next(app);
        };
    }
}
