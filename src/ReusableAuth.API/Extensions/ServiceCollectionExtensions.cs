using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Mvc;
using ReusableAuth.API.Middleware;
using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.API.Extensions;

public static class ServiceCollectionExtensions
{
    public static IServiceCollection AddApiServices(this IServiceCollection services)
    {
        services.AddRouting(options => options.LowercaseUrls = true);

        services.AddControllers()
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

        services.AddHealthChecks();
        services.AddSwaggerDocumentation();

        return services;
    }
}
