using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.IntegrationTests.Infrastructure;

/// <summary>
/// Hosts the API in memory against a dedicated SQL Server (LocalDB) test database, so relational behavior
/// (constraints, indexes, migrations) is tested for real. The database is dropped and re-migrated once per test run.
/// </summary>
public sealed class ReusableAuthApiFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string TestConnectionString =
        "Server=(localdb)\\MSSQLLocalDB;Database=ReusableAuth_IntegrationTests;Trusted_Connection=True;TrustServerCertificate=True";

    public async ValueTask InitializeAsync()
    {
        await using var scope = Services.CreateAsyncScope();
        var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        await context.Database.EnsureDeletedAsync();
        await context.Database.MigrateAsync();
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Development");
        builder.ConfigureAppConfiguration((_, configuration) =>
            configuration.AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["ConnectionStrings:DefaultConnection"] = TestConnectionString,
                ["Database:ApplyMigrationsOnStartup"] = "false",
                ["Serilog:MinimumLevel:Default"] = "Warning",
                ["Serilog:MinimumLevel:Override:Microsoft.AspNetCore"] = "Warning",
                ["Serilog:MinimumLevel:Override:Microsoft.EntityFrameworkCore.Database.Command"] = "Warning",
            }));
    }
}

/// <summary>Tests sharing the API host and test database run sequentially in this collection.</summary>
[CollectionDefinition(Name)]
public sealed class ApiCollection : ICollectionFixture<ReusableAuthApiFactory>
{
    public const string Name = "Api";
}
