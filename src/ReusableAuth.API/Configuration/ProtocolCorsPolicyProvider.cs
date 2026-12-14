using Microsoft.AspNetCore.Cors.Infrastructure;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using ReusableAuth.Application.Common.Interfaces;

namespace ReusableAuth.API.Configuration;

/// <summary>
/// The protocol endpoints' CORS policy: the origins in "Cors:AllowedOrigins" plus the web origins of active public
/// clients' redirect URIs, so a browser app registered through the client management API can call the token endpoint
/// without a configuration change. Other policy names are resolved as usual.
/// </summary>
internal sealed class ProtocolCorsPolicyProvider(IOptions<CorsOptions> corsOptions, IOptions<ProtocolCorsOptions> protocolOptions)
    : ICorsPolicyProvider
{
    private readonly DefaultCorsPolicyProvider _default = new(corsOptions);
    private readonly HashSet<string> _configuredOrigins =
        new(protocolOptions.Value.AllowedOrigins, StringComparer.OrdinalIgnoreCase);

    public async Task<CorsPolicy?> GetPolicyAsync(HttpContext context, string? policyName)
    {
        if (!string.Equals(policyName, ProtocolCorsOptions.PolicyName, StringComparison.Ordinal))
        {
            return await _default.GetPolicyAsync(context, policyName);
        }

        var clientOrigins = await context.RequestServices.GetRequiredService<IClientDirectory>()
            .GetBrowserOriginsAsync(context.RequestAborted);

        return new CorsPolicyBuilder()
            .SetIsOriginAllowed(origin => _configuredOrigins.Contains(origin) || clientOrigins.Contains(origin))
            .WithMethods(HttpMethods.Get, HttpMethods.Post)
            .WithHeaders(HeaderNames.Authorization, HeaderNames.ContentType)
            .SetPreflightMaxAge(TimeSpan.FromMinutes(10))
            .Build();
    }
}
