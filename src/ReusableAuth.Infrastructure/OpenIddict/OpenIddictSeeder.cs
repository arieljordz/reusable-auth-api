using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Infrastructure.OpenIddict;

public static class OpenIddictSeeder
{
    /// <summary>
    /// Creates or updates the management API scope, the API scopes under "OpenIddict:ApiScopes" and every client under
    /// "OpenIddict:Clients", so configuration is the source of truth for them (clients are marked as managed by
    /// configuration, read-only through the API). Clients that are no longer configured are kept and handed over to the
    /// client management API; API scopes that are no longer configured are deleted.
    /// </summary>
    public static async Task SeedOpenIddictAsync(this IServiceProvider services, CancellationToken cancellationToken = default)
    {
        await using var scope = services.CreateAsyncScope();
        var provider = scope.ServiceProvider;
        var scopeManager = provider.GetRequiredService<IOpenIddictScopeManager>();
        var applicationManager = provider.GetRequiredService<IOpenIddictApplicationManager>();
        var registrations = provider.GetRequiredService<IOptions<OidcClientRegistrationOptions>>().Value;
        var logger = provider.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(OpenIddictSeeder));

        // The management API scope plus the configured scopes of other APIs, each mapped to its token audience.
        var scopes = new List<OpenIddictScopeDescriptor>
        {
            new()
            {
                Name = OidcConstants.ApiScope,
                DisplayName = "Use the ReusableAuth management API on your behalf",
                Resources = { OidcConstants.ApiAudience },
            },
        };
        scopes.AddRange(registrations.ApiScopes.Select(apiScope => new OpenIddictScopeDescriptor
        {
            Name = apiScope.Key,
            DisplayName = string.IsNullOrWhiteSpace(apiScope.Value.DisplayName) ? apiScope.Key : apiScope.Value.DisplayName,
            Resources = { registrations.AudienceOf(apiScope.Key) },
        }));

        foreach (var descriptor in scopes)
        {
            var existingScope = await scopeManager.FindByNameAsync(descriptor.Name!, cancellationToken);
            if (existingScope is null)
            {
                await scopeManager.CreateAsync(descriptor, cancellationToken);
            }
            else
            {
                await scopeManager.UpdateAsync(existingScope, descriptor, cancellationToken);
            }
        }

        // Scopes exist only through configuration: one removed from it is deleted, so tokens can no longer be issued for it.
        var configured = scopes.Select(descriptor => descriptor.Name).ToHashSet(StringComparer.Ordinal);
        var stale = new List<object>();
        await foreach (var existingScope in scopeManager.ListAsync(cancellationToken: cancellationToken))
        {
            if (!configured.Contains(await scopeManager.GetNameAsync(existingScope, cancellationToken) ?? string.Empty))
            {
                stale.Add(existingScope);
            }
        }

        foreach (var existingScope in stale)
        {
            logger.LogInformation("Removing API scope {Scope}: it is no longer configured.",
                await scopeManager.GetNameAsync(existingScope, cancellationToken));
            await scopeManager.DeleteAsync(existingScope, cancellationToken);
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
