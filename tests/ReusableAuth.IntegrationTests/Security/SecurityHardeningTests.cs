using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.Hosting;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.Persistence.Context;
using ReusableAuth.Infrastructure.Services;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Security;

[Collection(ApiCollection.Name)]
public sealed class SecurityHardeningTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("/account/login")]
    [InlineData("/api/v1/does-not-exist")]
    [InlineData("/.well-known/openid-configuration")]
    public async Task Responses_CarryBrowserHardeningHeaders(string path)
    {
        using var client = factory.CreateBrowserClient();

        var response = await client.GetAsync(path, Ct);

        Assert.Equal("nosniff", Header(response, "X-Content-Type-Options"));
        Assert.Equal("DENY", Header(response, "X-Frame-Options"));
        Assert.Equal("no-referrer", Header(response, "Referrer-Policy"));
        var csp = Header(response, "Content-Security-Policy");
        Assert.Contains("frame-ancestors 'none'", csp);
        Assert.Contains("default-src 'none'", csp);
    }

    [Fact]
    public async Task ApiResponses_AreNotCached()
    {
        var (client, _, _) = await factory.SignedInUserAsync();
        using var cleanup = client;

        var response = await client.GetAsync("/api/v1/users/me", Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task GlobalLimit_AppliesToEveryEndpointButHealth()
    {
        using var limited = factory.WithWebHostBuilder(builder => builder.ConfigureAppConfiguration((_, configuration) =>
            configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["RateLimiting:Global:PermitLimit"] = "3",
                ["RateLimiting:Global:Window"] = "00:10:00",
            })));
        using var client = factory.CreateBrowserClient(limited);

        var statuses = new List<HttpStatusCode>();
        for (var i = 0; i < 4; i++)
        {
            statuses.Add((await client.GetAsync("/.well-known/openid-configuration", Ct)).StatusCode);
        }

        Assert.Equal([HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.OK, HttpStatusCode.TooManyRequests], statuses);
        // The management API shares the same per-IP budget, and health checks are never limited.
        Assert.Equal(HttpStatusCode.TooManyRequests, (await client.GetAsync("/api/v1/users/me", Ct)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health", Ct)).StatusCode);
    }

    [Fact]
    public async Task DataProtectionKeys_AreStoredInTheDatabase_EncryptedOutsideDevelopment()
    {
        using var production = factory.AsProduction();
        var keyManager = production.Services.GetRequiredService<IKeyManager>();
        var now = DateTimeOffset.UtcNow;
        var key = keyManager.CreateNewKey(now.AddDays(-1), now.AddDays(1));
        var friendlyName = $"key-{key.KeyId:D}";

        try
        {
            await using (var scope = production.Services.CreateAsyncScope())
            {
                var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
                var stored = await db.DataProtectionKeys.SingleAsync(k => k.FriendlyName == friendlyName, Ct);
                Assert.Contains("EncryptedData", stored.Xml);
                Assert.DoesNotContain("<value>", stored.Xml);
            }

            // Another instance with the same certificate reads the key back and can use it.
            using var otherInstance = factory.AsProduction();
            var reloaded = otherInstance.Services.GetRequiredService<IKeyManager>().GetAllKeys()
                .Single(k => k.KeyId == key.KeyId);
            Assert.NotNull(reloaded.Descriptor);
        }
        finally
        {
            // Development hosts sharing this database have no certificate to decrypt it.
            await using var scope = factory.Services.CreateAsyncScope();
            var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            await db.DataProtectionKeys.Where(k => k.FriendlyName == friendlyName).ExecuteDeleteAsync(Ct);
        }
    }

    [Fact]
    public void Production_RefusesToStartWithoutADataProtectionCertificate()
    {
        using var production = factory.AsProduction(new Dictionary<string, string?>
        {
            ["DataProtection:Certificate:Path"] = null,
            ["DataProtection:Certificate:Password"] = null,
        });

        var exception = Assert.ThrowsAny<Exception>(() => production.CreateClient());

        Assert.Contains("DataProtection:Certificate", exception.ToString());
    }

    [Fact]
    public async Task SigningKeyRotation_PublishesTheNextKeyBeforeItSigns()
    {
        var current = TestCertificates.SigningPath;
        var next = TestCertificates.Create(
            "next-signing.pfx", X509KeyUsageFlags.DigitalSignature, DateTimeOffset.UtcNow.AddDays(7), DateTimeOffset.UtcNow.AddDays(400));
        var expired = TestCertificates.Create(
            "old-signing.pfx", X509KeyUsageFlags.DigitalSignature, DateTimeOffset.UtcNow.AddDays(-60), DateTimeOffset.UtcNow.AddDays(-1));

        using var production = factory.AsProduction(new Dictionary<string, string?>
        {
            // Listed first on purpose: the not-yet-valid key must not be chosen for signing.
            ["OpenIddict:Server:SigningCertificates:0:Path"] = next,
            ["OpenIddict:Server:SigningCertificates:0:Password"] = TestCertificates.Password,
            ["OpenIddict:Server:SigningCertificates:1:Path"] = current,
            ["OpenIddict:Server:SigningCertificates:1:Password"] = TestCertificates.Password,
            ["OpenIddict:Server:SigningCertificates:2:Path"] = expired,
            ["OpenIddict:Server:SigningCertificates:2:Password"] = TestCertificates.Password,
        });
        using var client = factory.CreateBrowserClient(production);

        var token = await client.TokenRequestAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = TestClients.Service,
            ["client_secret"] = TestClients.ServiceSecret,
        });
        Assert.NotNull(token.AccessToken);

        using var jwks = JsonDocument.Parse(await client.GetStringAsync("/.well-known/jwks", Ct));
        var published = jwks.RootElement.GetProperty("keys").EnumerateArray()
            .ToDictionary(k => k.GetProperty("kid").GetString()!, ThumbprintOf);

        // Current and next are published; the expired one is not.
        Assert.Equal(
            new[] { TestCertificates.Thumbprint(current), TestCertificates.Thumbprint(next) }.Order(),
            published.Values.Order());
        Assert.Equal(TestCertificates.Thumbprint(current), published[KeyIdOf(token.AccessToken!)]);
    }

    [Fact]
    public async Task Maintenance_RemovesOnlyDataPastItsRetention()
    {
        var (_, userId) = await factory.CreateVerifiedUserAsync();
        var now = DateTimeOffset.UtcNow;
        var oldSession = UserSession.Start(userId, now.AddDays(-90), TimeSpan.FromHours(1), false, null, null);
        var recentlyEnded = UserSession.Start(userId, now.AddDays(-2), TimeSpan.FromHours(1), false, null, null);
        var active = UserSession.Start(userId, now, TimeSpan.FromHours(1), false, null, null);
        var oldAudit = AuditLog.Record(now.AddDays(-400), "test.old_event", true, userId);
        var recentAudit = AuditLog.Record(now.AddDays(-1), "test.recent_event", true, userId);
        oldSession.Revoke(SessionRevocationReason.Logout, now.AddDays(-90));

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        db.AddRange(oldSession, recentlyEnded, active, oldAudit, recentAudit);
        await db.SaveChangesAsync(Ct);

        var result = await scope.ServiceProvider.GetRequiredService<MaintenanceRunner>().RunAsync(Ct);

        Assert.True(result.SessionsDeleted >= 1);
        Assert.True(result.AuditLogsDeleted >= 1);
        var sessionIds = await db.UserSessions.Where(s => s.UserId == userId).Select(s => s.Id).ToListAsync(Ct);
        Assert.DoesNotContain(oldSession.Id, sessionIds);
        Assert.Contains(recentlyEnded.Id, sessionIds);
        Assert.Contains(active.Id, sessionIds);
        var auditIds = await db.AuditLogs.Where(l => l.UserId == userId).Select(l => l.Id).ToListAsync(Ct);
        Assert.DoesNotContain(oldAudit.Id, auditIds);
        Assert.Contains(recentAudit.Id, auditIds);
    }

    private static string? Header(HttpResponseMessage response, string name) =>
        response.Headers.TryGetValues(name, out var values) || response.Content.Headers.TryGetValues(name, out values)
            ? string.Join(", ", values)
            : null;

    private static string ThumbprintOf(JsonElement key) =>
        X509CertificateLoader.LoadCertificate(Convert.FromBase64String(key.GetProperty("x5c")[0].GetString()!)).Thumbprint;

    private static string KeyIdOf(string jwt)
    {
        var header = jwt.Split('.')[0].Replace('-', '+').Replace('_', '/');
        header = header.PadRight(header.Length + ((4 - (header.Length % 4)) % 4), '=');
        using var json = JsonDocument.Parse(Encoding.UTF8.GetString(Convert.FromBase64String(header)));
        return json.RootElement.GetProperty("kid").GetString()!;
    }
}
