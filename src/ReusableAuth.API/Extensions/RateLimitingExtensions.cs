using System.Globalization;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using ReusableAuth.API.Configuration;
using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.API.Extensions;

public static class RateLimitPolicies
{
    public const string Authentication = "authentication";
    public const string AccountEmail = "account-email";
    public const string Token = "token";

    /// <summary>Partition prefix of the global per-IP limit (not an endpoint policy).</summary>
    public const string Global = "global";
}

public static class RateLimitingExtensions
{
    public const string RejectionMessage = "Too many requests. Try again later.";

    public static IServiceCollection AddApiRateLimiting(this IServiceCollection services)
    {
        services.AddOptions<RateLimitingOptions>()
            .BindConfiguration(RateLimitingOptions.SectionName)
            .ValidateDataAnnotations()
            .ValidateOnStart();

        services.AddRateLimiter(options =>
        {
            options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
            options.OnRejected = async (context, cancellationToken) =>
            {
                if (context.Lease.TryGetMetadata(MetadataName.RetryAfter, out var retryAfter))
                {
                    context.HttpContext.Response.Headers.RetryAfter =
                        Math.Ceiling(retryAfter.TotalSeconds).ToString(CultureInfo.InvariantCulture);
                }

                await context.HttpContext.Response.WriteAsJsonAsync(ApiResponse.Fail(RejectionMessage), cancellationToken);
            };

            options.GlobalLimiter = PartitionedRateLimiter.Create<HttpContext, string>(httpContext =>
                httpContext.Request.Path.StartsWithSegments("/health")
                    ? RateLimitPartition.GetNoLimiter("health")
                    : PerIp(httpContext, RateLimitPolicies.Global, limits => limits.Global));

            options.AddPolicy(RateLimitPolicies.Authentication, httpContext =>
                PerIp(httpContext, RateLimitPolicies.Authentication, limits => limits.Authentication));
            options.AddPolicy(RateLimitPolicies.AccountEmail, httpContext =>
                PerIp(httpContext, RateLimitPolicies.AccountEmail, limits => limits.AccountEmail));
            options.AddPolicy(RateLimitPolicies.Token, httpContext =>
                PerIp(httpContext, RateLimitPolicies.Token, limits => limits.Token));
        });

        return services;
    }

    private static RateLimitPartition<string> PerIp(
        HttpContext httpContext,
        string policy,
        Func<RateLimitingOptions, RateLimitingOptions.FixedWindowLimit> select)
    {
        var limit = select(httpContext.RequestServices.GetRequiredService<IOptions<RateLimitingOptions>>().Value);
        var ip = httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";

        return RateLimitPartition.GetFixedWindowLimiter($"{policy}:{ip}", _ => new FixedWindowRateLimiterOptions
        {
            PermitLimit = limit.PermitLimit,
            Window = limit.Window,
            QueueLimit = 0,
            AutoReplenishment = true,
        });
    }
}
