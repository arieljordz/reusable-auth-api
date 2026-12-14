using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;

namespace ReusableAuth.Infrastructure.OpenIddict;

public static class OpenIddictSeeder
{
    /// <summary>
    /// Creates or updates the management API scope and every client under "OpenIddict:Clients", so configuration is the
    /// source of truth for those clients. Clients that are no longer configured are left untouched.
    /// </summary>
    public static async Task SeedOpenIddictAsync(this IServiceProvider services, CancellationToken cancellationToken = default)
    {
        await using var scope = services.CreateAsyncScope();
        var provider = scope.ServiceProvider;
        var scopeManager = provider.GetRequiredService<IOpenIddictScopeManager>();
        var applicationManager = provider.GetRequiredService<IOpenIddictApplicationManager>();
        var registrations = provider.GetRequiredService<IOptions<OidcClientRegistrationOptions>>().Value;
        var logger = provider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(OpenIddictSeeder));

        var apiScope = new OpenIddictScopeDescriptor
        {
            Name = OidcConstants.ApiScope,
            DisplayName = "Use the ReusableAuth management API on your behalf",
            Resources = { OidcConstants.ApiAudience },
        };

        var existingScope = await scopeManager.FindByNameAsync(OidcConstants.ApiScope, cancellationToken);
        if (existingScope is null)
        {
            await scopeManager.CreateAsync(apiScope, cancellationToken);
        }
        else
        {
            await scopeManager.UpdateAsync(existingScope, apiScope, cancellationToken);
        }

        foreach (var (clientId, definition) in registrations.Clients)
        {
            var descriptor = OidcClientRules.ToDescriptor(clientId, definition);
            var application = await applicationManager.FindByClientIdAsync(clientId, cancellationToken);

            if (application is null)
            {
                await applicationManager.CreateAsync(descriptor, cancellationToken);
                logger.LogInformation("Registered OpenID Connect client {ClientId} from configuration.", clientId);
            }
            else
            {
                await applicationManager.UpdateAsync(application, descriptor, cancellationToken);
                logger.LogInformation("Updated OpenID Connect client {ClientId} from configuration.", clientId);
            }
        }
    }
}
