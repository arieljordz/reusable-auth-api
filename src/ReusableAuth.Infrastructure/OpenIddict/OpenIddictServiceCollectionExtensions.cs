using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using OpenIddict.Server;
using ReusableAuth.Infrastructure.Persistence.Context;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

public static class OpenIddictServiceCollectionExtensions
{
    /// <summary>
    /// OpenIddict as the OAuth 2.0 / OpenID Connect server (authorization code + PKCE, refresh token and client
    /// credentials flows only), stored in SQL Server through EF Core, plus local validation of its access tokens for the
    /// management API. Implicit, hybrid and password flows are deliberately not enabled.
    /// </summary>
    internal static IServiceCollection AddOpenIddictServices(this IServiceCollection services)
    {
        services.AddOptions<OpenIddictServerSettings>()
            .BindConfiguration(OpenIddictServerSettings.SectionName)
            .ValidateDataAnnotations()
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<OpenIddictServerSettings>, OpenIddictServerSettingsValidator>());

        services.AddOptions<OidcClientRegistrationOptions>()
            .BindConfiguration(OidcClientRegistrationOptions.SectionName)
            .ValidateOnStart();
        services.TryAddEnumerable(
            ServiceDescriptor.Singleton<IValidateOptions<OidcClientRegistrationOptions>, OidcClientRegistrationValidator>());

        services.AddOpenIddict()
            .AddCore(options => options
                .UseEntityFrameworkCore()
                .UseDbContext<ApplicationDbContext>()
                .ReplaceDefaultEntities<Guid>())
            .AddServer(options =>
            {
                options.SetAuthorizationEndpointUris(OidcConstants.Endpoints.Authorize)
                    .SetTokenEndpointUris(OidcConstants.Endpoints.Token)
                    .SetUserInfoEndpointUris(OidcConstants.Endpoints.UserInfo)
                    .SetEndSessionEndpointUris(OidcConstants.Endpoints.EndSession)
                    .SetRevocationEndpointUris(OidcConstants.Endpoints.Revocation)
                    .SetIntrospectionEndpointUris(OidcConstants.Endpoints.Introspection);

                options.AllowAuthorizationCodeFlow()
                    .AllowRefreshTokenFlow()
                    .AllowClientCredentialsFlow()
                    .RequireProofKeyForCodeExchange();

                options.RegisterScopes(
                    Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Roles, Scopes.OfflineAccess, OidcConstants.ApiScope,
                    OidcConstants.PermissionsScope);
                options.RegisterClaims(
                    Claims.Subject, Claims.Name, Claims.GivenName, Claims.FamilyName, Claims.Email, Claims.EmailVerified,
                    Claims.Role, Claims.AuthenticationTime, Domain.Constants.AuthClaimTypes.SessionId,
                    Domain.Constants.AuthClaimTypes.Permission);

                // Plain signed JWTs (JWS), so resource servers on any stack can validate access tokens with the JWKS.
                options.DisableAccessTokenEncryption();

                // Keys, lifetimes, issuer and reuse leeway come from configuration (ConfigureOpenIddictServerOptions).
                options.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableTokenEndpointPassthrough()
                    .EnableUserInfoEndpointPassthrough()
                    .EnableEndSessionEndpointPassthrough();

                options.AddEventHandler(RejectEndedSessionServerTokens.Descriptor);
                options.AddEventHandler(TokenReuseAuditHandler.Descriptor);
                options.AddEventHandler(RejectDisabledClients<OpenIddictServerEvents.ValidateAuthorizationRequestContext>.Descriptor);
                options.AddEventHandler(RejectDisabledClients<OpenIddictServerEvents.ValidateTokenRequestContext>.Descriptor);
                options.AddEventHandler(RejectDisabledClients<OpenIddictServerEvents.ValidateIntrospectionRequestContext>.Descriptor);
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                options.UseAspNetCore();

                // The management API only accepts tokens issued for it, and re-checks the database on each request so
                // revoked tokens and ended sessions stop working immediately.
                options.AddAudiences(OidcConstants.ApiAudience);
                options.EnableAuthorizationEntryValidation();
                options.EnableTokenEntryValidation();
                options.AddEventHandler(RejectEndedSessionAccessTokens.Descriptor);
            });

        services.AddSingleton<IConfigureOptions<OpenIddictServerOptions>, ConfigureOpenIddictServerOptions>();

        // Configured API scopes are accepted in requests and listed in the discovery document.
        services.AddOptions<OpenIddictServerOptions>()
            .Configure<IOptions<OidcClientRegistrationOptions>>((options, registrations) =>
                options.Scopes.UnionWith(registrations.Value.ApiScopes.Keys));
        services.AddScoped<OidcAuthorizationService>();

        return services;
    }
}
