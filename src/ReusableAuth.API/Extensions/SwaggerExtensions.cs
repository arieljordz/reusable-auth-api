using Microsoft.AspNetCore.Authorization;
using Microsoft.OpenApi;
using ReusableAuth.Infrastructure.OpenIddict;
using Swashbuckle.AspNetCore.SwaggerGen;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.API.Extensions;

/// <summary>
/// Swagger setup. Protected endpoints declare two ways to authenticate: OAuth2 Authorization Code + PKCE (the "Authorize"
/// button signs in through /connect/authorize as the "swagger-ui" public client) or a pasted bearer access token.
/// </summary>
public static class SwaggerExtensions
{
    public const string DocumentName = "v1";
    public const string OAuth2Scheme = "oauth2";
    public const string BearerScheme = "Bearer";

    /// <summary>Public client Swagger UI signs in as; register it in OpenIddict:Clients (Development config does).</summary>
    public const string SwaggerClientId = "swagger-ui";

    private static readonly string[] SwaggerScopes =
        [Scopes.OpenId, Scopes.Profile, Scopes.Email, Scopes.Roles, OidcConstants.ApiScope];

    public static IServiceCollection AddSwaggerDocumentation(this IServiceCollection services)
    {
        services.AddEndpointsApiExplorer();
        services.AddSwaggerGen(options =>
        {
            options.SwaggerDoc(DocumentName, new OpenApiInfo
            {
                Title = "ReusableAuth API",
                Version = DocumentName,
                Description = "Centralized authentication and authorization platform: user, role, permission " +
                              "and client management APIs. OAuth 2.0 / OpenID Connect protocol endpoints are served under " +
                              "/connect, with discovery at /.well-known/openid-configuration.",
            });

            options.AddSecurityDefinition(OAuth2Scheme, new OpenApiSecurityScheme
            {
                Type = SecuritySchemeType.OAuth2,
                Description = "Sign in through the ReusableAuth authorization server (Authorization Code + PKCE).",
                Flows = new OpenApiOAuthFlows
                {
                    AuthorizationCode = new OpenApiOAuthFlow
                    {
                        AuthorizationUrl = new Uri("/" + OidcConstants.Endpoints.Authorize, UriKind.Relative),
                        TokenUrl = new Uri("/" + OidcConstants.Endpoints.Token, UriKind.Relative),
                        Scopes = new Dictionary<string, string>
                        {
                            [Scopes.OpenId] = "Sign in",
                            [Scopes.Profile] = "Name",
                            [Scopes.Email] = "Email address",
                            [Scopes.Roles] = "Roles",
                            [OidcConstants.ApiScope] = "Call the management API",
                        },
                    },
                },
            });

            options.AddSecurityDefinition(BearerScheme, new OpenApiSecurityScheme
            {
                Type = SecuritySchemeType.Http,
                Scheme = "bearer",
                BearerFormat = "JWT",
                Description = $"An access token issued by ReusableAuth with the '{OidcConstants.ApiScope}' scope.",
            });

            options.OperationFilter<AuthorizationOperationFilter>();

            foreach (var xmlFile in new[] { "ReusableAuth.API.xml", "ReusableAuth.Application.xml" })
            {
                var path = Path.Combine(AppContext.BaseDirectory, xmlFile);
                if (File.Exists(path))
                {
                    options.IncludeXmlComments(path, includeControllerXmlComments: true);
                }
            }
        });

        return services;
    }

    /// <summary>Call only in environments where exposing the API description is acceptable.</summary>
    public static WebApplication UseSwaggerDocumentation(this WebApplication app)
    {
        app.UseSwagger();
        app.UseSwaggerUI(options =>
        {
            options.SwaggerEndpoint($"/swagger/{DocumentName}/swagger.json", "ReusableAuth API v1");
            options.DocumentTitle = "ReusableAuth API";
            options.OAuthClientId(SwaggerClientId);
            options.OAuthUsePkce();
            options.OAuthScopes(SwaggerScopes);
        });

        return app;
    }

    /// <summary>
    /// Every controller endpoint requires authentication unless it has [AllowAnonymous] (see Program.cs), so mark the
    /// others as protected and document their 401/403 responses.
    /// </summary>
    private sealed class AuthorizationOperationFilter : IOperationFilter
    {
        public void Apply(OpenApiOperation operation, OperationFilterContext context)
        {
            var method = context.MethodInfo;
            var allowsAnonymous = method.GetCustomAttributes(true).OfType<IAllowAnonymous>().Any()
                                  || (method.DeclaringType?.GetCustomAttributes(true).OfType<IAllowAnonymous>().Any() ?? false);
            if (allowsAnonymous)
            {
                return;
            }

            operation.Security ??= [];
            operation.Security.Add(new OpenApiSecurityRequirement
            {
                [new OpenApiSecuritySchemeReference(OAuth2Scheme, context.Document)] = [.. SwaggerScopes],
            });
            operation.Security.Add(new OpenApiSecurityRequirement
            {
                [new OpenApiSecuritySchemeReference(BearerScheme, context.Document)] = [],
            });

            operation.Responses ??= new OpenApiResponses();
            operation.Responses.TryAdd("401", new OpenApiResponse { Description = "Not signed in, or the token is invalid." });
            operation.Responses.TryAdd("403", new OpenApiResponse { Description = "Signed in but not allowed." });
        }
    }
}
