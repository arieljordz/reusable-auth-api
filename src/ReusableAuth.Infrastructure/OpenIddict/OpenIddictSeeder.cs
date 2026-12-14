using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Infrastructure.OpenIddict;

public static class OpenIddictSeeder
{
    /// <summary>
    /// Creates or updates the management API scope and every client under "OpenIddict:Clients", so configuration is the
    /// source of truth for those clients (marked as managed by configuration, read-only through the API). Clients that
    /// are no longer configured are kept and handed over to the client management API.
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

        var now = provider.GetRequiredService<TimeProvider>().GetUtcNow();

        foreach (var (clientId, definition) in registrations.Clients)
        {
            var descriptor = OidcClientRules.ToDescriptor(clientId, definition);
            ClientProperties.SetManagedBy(descriptor, ClientManagedBy.Configuration);
            ClientProperties.SetStatus(descriptor, ClientStatus.Active);

            var application = await applicationManager.FindByClientIdAsync(clientId, cancellationToken);
            if (application is null)
            {
                ClientProperties.SetTimestamp(descriptor, ClientProperties.CreatedAt, now);
                await applicationManager.CreateAsync(descriptor, cancellationToken);
                logger.LogInformation("Registered OpenID Connect client {ClientId} from configuration.", clientId);
            }
            else
            {
                var existing = await applicationManager.GetPropertiesAsync(application, cancellationToken);
                if (existing.TryGetValue(ClientProperties.CreatedAt, out var createdAt))
                {
                    descriptor.Properties[ClientProperties.CreatedAt] = createdAt;
                }

                await applicationManager.UpdateAsync(application, descriptor, cancellationToken);
                logger.LogInformation("Updated OpenID Connect client {ClientId} from configuration.", clientId);
            }
        }

        // Clients removed from configuration stay registered (their users' grants and permissions survive) and are
        // handed over to the client management API.
        await foreach (var application in applicationManager.ListAsync(cancellationToken: cancellationToken))
        {
            var clientId = await applicationManager.GetClientIdAsync(application, cancellationToken);
            var properties = await applicationManager.GetPropertiesAsync(application, cancellationToken);
            if (clientId is null || registrations.Clients.ContainsKey(clientId)
                || ClientProperties.GetManagedBy(properties) != ClientManagedBy.Configuration)
            {
                continue;
            }

            var descriptor = new OpenIddictApplicationDescriptor();
            await applicationManager.PopulateAsync(descriptor, application, cancellationToken);
            ClientProperties.SetManagedBy(descriptor, ClientManagedBy.Api);
            ClientProperties.SetTimestamp(descriptor, ClientProperties.UpdatedAt, now);
            await applicationManager.UpdateAsync(application, descriptor, cancellationToken);
            logger.LogInformation(
                "OpenID Connect client {ClientId} is no longer configured; it is now managed through the API.", clientId);
        }
    }
}
