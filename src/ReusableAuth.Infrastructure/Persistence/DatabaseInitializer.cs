using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using ReusableAuth.Infrastructure.Identity;
using ReusableAuth.Infrastructure.OpenIddict;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Persistence;

public static class DatabaseInitializer
{
    /// <summary>
    /// Applies pending migrations when <see cref="DatabaseOptions.ApplyMigrationsOnStartup"/> is on (Development only by
    /// default), then seeds the OpenID Connect scopes and configured clients when <see cref="DatabaseOptions.SeedOnStartup"/>
    /// is on. Production should run migrations as a deployment step, not from every app instance. Finally, if
    /// <see cref="BootstrapOptions.SuperAdminEmail"/> is set and no SuperAdmin exists, makes that account SuperAdmin.
    /// </summary>
    public static async Task InitializeDatabaseAsync(this IServiceProvider services, CancellationToken cancellationToken = default)
    {
        var options = services.GetRequiredService<IOptions<DatabaseOptions>>().Value;

        if (options.ApplyMigrationsOnStartup)
        {
            await using var scope = services.CreateAsyncScope();
            var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
            var logger = scope.ServiceProvider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(DatabaseInitializer));

            var pending = (await context.Database.GetPendingMigrationsAsync(cancellationToken)).ToList();
            if (pending.Count == 0)
            {
                logger.LogInformation("Database is up to date.");
            }
            else
            {
                logger.LogInformation("Applying {Count} pending migration(s): {Migrations}", pending.Count, pending);
                await context.Database.MigrateAsync(cancellationToken);
            }
        }

        if (options.SeedOnStartup)
        {
            await services.SeedOpenIddictAsync(cancellationToken);
        }

        if (services.GetRequiredService<IOptions<BootstrapOptions>>().Value.SuperAdminEmail is { Length: > 0 } superAdminEmail)
        {
            await using var scope = services.CreateAsyncScope();
            await scope.ServiceProvider.GetRequiredService<SuperAdminBootstrapper>().RunAsync(superAdminEmail, cancellationToken);
        }
    }
}
