using Microsoft.OpenApi;

namespace ReusableAuth.API.Extensions;

/// <summary>
/// Swagger setup. Bearer and OAuth2 Authorization Code + PKCE security schemes are added in Phase 4,
/// once OpenIddict issues tokens.
/// </summary>
public static class SwaggerExtensions
{
    public const string DocumentName = "v1";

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
                              "and client management APIs. OAuth 2.0 / OpenID Connect protocol endpoints are served under /connect.",
            });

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
        });

        return app;
    }
}
