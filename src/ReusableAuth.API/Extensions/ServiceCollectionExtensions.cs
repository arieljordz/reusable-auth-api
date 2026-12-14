using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using ReusableAuth.API.Configuration;
using ReusableAuth.API.Middleware;
using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.API.Extensions;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddApiServices(this IServiceCollection services)
    {
        services.AddRouting(options => options.LowercaseUrls = true);

        // Views only serve the hosted login, consent and logout pages; everything else is JSON.
        services.AddControllersWithViews()
            .AddJsonOptions(options => options.JsonSerializerOptions.Converters.Add(new JsonStringEnumConverter()));
        services.Configure<ApiBehaviorOptions>(options =>
            options.InvalidModelStateResponseFactory = context =>
            {
                // Model binding failures (malformed JSON, wrong types) use the same envelope as FluentValidation errors.
                var errors = context.ModelState
                    .Where(entry => entry.Value is { Errors.Count: > 0 })
                    .SelectMany(entry => entry.Value!.Errors.Select(error => new ApiError(
                        FieldName.ToCamelCase(entry.Key.TrimStart('$', '.')),
                        string.IsNullOrWhiteSpace(error.ErrorMessage) ? "The value is invalid." : error.ErrorMessage)))
                    .ToList();

                return new BadRequestObjectResult(ApiResponse.Fail("Validation failed.", errors));
            });

        services.AddProblemDetails();
        services.AddExceptionHandler<GlobalExceptionHandler>();

        services.AddApiAuthentication();
        services.AddApiRateLimiting();
        services.AddProtocolCors();

        services.AddHealthChecks();
        services.AddSwaggerDocumentation();

        return services;
    }

    private static IServiceCollection AddProtocolCors(this IServiceCollection services)
    {
        services.AddOptions<ProtocolCorsOptions>()
            .BindConfiguration(ProtocolCorsOptions.SectionName)
            .Validate(
                options => options.AllowedOrigins.All(ProtocolCorsOptions.IsValidOrigin),
                "Cors:AllowedOrigins must contain exact origins such as https://app.example.com (HTTP only for localhost), " +
                "without paths, trailing slashes or wildcards.")
            .ValidateOnStart();

        services.AddCors();
        services.AddOptions<CorsOptions>()
            .Configure<IOptions<ProtocolCorsOptions>>((cors, protocol) =>
                cors.AddPolicy(ProtocolCorsOptions.PolicyName, policy => policy
                    .WithOrigins([.. protocol.Value.AllowedOrigins])
                    .WithMethods(HttpMethods.Get, HttpMethods.Post)
                    .WithHeaders(HeaderNames.Authorization, HeaderNames.ContentType)
                    .SetPreflightMaxAge(TimeSpan.FromMinutes(10))));

        return services;
    }
}
