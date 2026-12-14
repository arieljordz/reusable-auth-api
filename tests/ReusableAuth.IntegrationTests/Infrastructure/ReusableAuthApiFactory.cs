using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Infrastructure.OpenIddict;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.IntegrationTests.Infrastructure;

/// <summary>
/// Hosts the API in memory against a dedicated SQL Server (LocalDB) test database, so relational behavior
/// (constraints, indexes, migrations) is tested for real. The database is dropped and re-migrated once per test run,
/// then the OpenID Connect test clients below are seeded. Outgoing email is captured in <see cref="Emails"/>.
/// </summary>
public sealed class ReusableAuthApiFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string TestConnectionString =
        "Server=(localdb)\\MSSQLLocalDB;Database=ReusableAuth_IntegrationTests;Trusted_Connection=True;TrustServerCertificate=True";

    public CapturingEmailSender Emails { get; } = new();

    public async ValueTask InitializeAsync()
    {
        await using (var scope = Services.CreateAsyncScope())
        {
            var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            await context.Database.EnsureDeletedAsync();
            await context.Database.MigrateAsync();
        }

        await Services.SeedOpenIddictAsync();
    }

    /// <summary>
    /// A client with its own cookie jar. HTTPS base address, because the session cookie is Secure and is only sent over HTTPS.
    /// </summary>
    public HttpClient CreateBrowserClient(WebApplicationFactory<Program>? host = null) =>
        (host ?? this).CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            HandleCookies = true,
            AllowAutoRedirect = false,
        });

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration((_, configuration) =>
            configuration.AddInMemoryCollection(Settings()));

        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton(Emails);
            services.AddSingleton<IEmailSender>(Emails);
        });
    }

    private static Dictionary<string, string?> Settings()
    {
        var settings = new Dictionary<string, string?>
        {
            ["ConnectionStrings:DefaultConnection"] = TestConnectionString,
            ["Database:ApplyMigrationsOnStartup"] = "false",
            // Seeded explicitly in InitializeAsync, after the test database exists.
            ["Database:SeedOnStartup"] = "false",
            ["Account:EmailVerificationUrl"] = "https://app.example.test/verify-email",
            ["Account:PasswordResetUrl"] = "https://app.example.test/reset-password",
            ["Email:Provider"] = "PickupDirectory",
            ["Email:FromAddress"] = "no-reply@example.test",
            ["OpenIddict:Server:KeySource"] = "Ephemeral",
            ["Cors:AllowedOrigins:0"] = TestClients.SpaOrigin,
            ["RateLimiting:Authentication:PermitLimit"] = "100000",
            ["RateLimiting:AccountEmail:PermitLimit"] = "100000",
            ["RateLimiting:Token:PermitLimit"] = "100000",
            ["RateLimiting:Global:PermitLimit"] = "100000",
            // Tests run the maintenance pass directly; a timer would race with them on the shared database.
            ["Maintenance:Enabled"] = "false",
            ["Serilog:MinimumLevel:Default"] = "Warning",
            ["Serilog:MinimumLevel:Override:Microsoft.AspNetCore"] = "Warning",
            ["Serilog:MinimumLevel:Override:Microsoft.EntityFrameworkCore.Database.Command"] = "Warning",
        };

        foreach (var (key, value) in TestClients.Configuration())
        {
            settings[key] = value;
        }

        return settings;
    }
}

/// <summary>Tests sharing the API host and test database run sequentially in this collection.</summary>
[CollectionDefinition(Name)]
public sealed class ApiCollection : ICollectionFixture<ReusableAuthApiFactory>
{
    public const string Name = "Api";
}
