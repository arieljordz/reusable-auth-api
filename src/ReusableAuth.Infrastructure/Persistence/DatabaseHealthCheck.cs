using Microsoft.Extensions.Diagnostics.HealthChecks;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Persistence;

/// <summary>Readiness: the API can only serve requests while it can reach its database.</summary>
public sealed class DatabaseHealthCheck(ApplicationDbContext context) : IHealthCheck
{
    public const string Name = "database";

    /// <summary>Tag of checks that decide readiness (/health/ready), as opposed to liveness (/health/live).</summary>
    public const string ReadinessTag = "ready";

    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext healthContext, CancellationToken cancellationToken = default) =>
        await context.Database.CanConnectAsync(cancellationToken)
            ? HealthCheckResult.Healthy()
            // No exception details: health responses are anonymous.
            : HealthCheckResult.Unhealthy("The database is unreachable.");
}
