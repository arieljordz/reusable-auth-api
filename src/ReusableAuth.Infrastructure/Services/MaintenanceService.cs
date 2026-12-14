using System.ComponentModel.DataAnnotations;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using ReusableAuth.Infrastructure.OpenIddict;
using ReusableAuth.Infrastructure.Persistence.Context;

namespace ReusableAuth.Infrastructure.Services;

/// <summary>Database clean-up settings, bound from "Maintenance".</summary>
public sealed class MaintenanceOptions
{
    public const string SectionName = "Maintenance";

    public bool Enabled { get; set; } = true;

    [Range(typeof(TimeSpan), "00:01:00", "1.00:00:00")]
    public TimeSpan Interval { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How long audit events are kept.</summary>
    [Range(typeof(TimeSpan), "7.00:00:00", "3650.00:00:00")]
    public TimeSpan AuditLogRetention { get; set; } = TimeSpan.FromDays(365);

    /// <summary>How long a session is kept after it was revoked or expired (it stays visible in its owner's history).</summary>
    [Range(typeof(TimeSpan), "1.00:00:00", "365.00:00:00")]
    public TimeSpan EndedSessionRetention { get; set; } = TimeSpan.FromDays(30);
}

public sealed record MaintenanceResult(long TokensPruned, long AuthorizationsPruned, int SessionsDeleted, int AuditLogsDeleted);

/// <summary>One clean-up pass. Each step is a set-based delete, safe to repeat and to run from several instances.</summary>
public sealed class MaintenanceRunner(
    ApplicationDbContext db,
    IOpenIddictTokenManager tokenManager,
    IOpenIddictAuthorizationManager authorizationManager,
    IOptions<MaintenanceOptions> options,
    IOptions<OpenIddictServerSettings> serverSettings,
    TimeProvider timeProvider)
{
    public async Task<MaintenanceResult> RunAsync(CancellationToken cancellationToken)
    {
        var now = timeProvider.GetUtcNow();

        // Only tokens older than the longest token lifetime: a redeemed refresh token must stay on record while it could
        // still be replayed, or its reuse could no longer be detected (and its chain revoked).
        var tokenThreshold = now - serverSettings.Value.RefreshTokenLifetime - TimeSpan.FromDays(1);
        var tokens = await tokenManager.PruneAsync(tokenThreshold, cancellationToken);
        var authorizations = await authorizationManager.PruneAsync(tokenThreshold, cancellationToken);

        var sessionThreshold = now - options.Value.EndedSessionRetention;
        var sessions = await db.UserSessions
            .Where(s => s.RevokedAtUtc < sessionThreshold || s.ExpiresAtUtc < sessionThreshold)
            .ExecuteDeleteAsync(cancellationToken);

        var auditThreshold = now - options.Value.AuditLogRetention;
        var auditLogs = await db.AuditLogs.Where(l => l.OccurredAtUtc < auditThreshold).ExecuteDeleteAsync(cancellationToken);

        return new MaintenanceResult(tokens, authorizations, sessions, auditLogs);
    }
}

/// <summary>Runs <see cref="MaintenanceRunner"/> on a timer. A failed pass is logged and retried at the next interval.</summary>
internal sealed class MaintenanceService(
    IServiceScopeFactory scopeFactory,
    IOptions<MaintenanceOptions> options,
    TimeProvider timeProvider,
    ILogger<MaintenanceService> logger) : BackgroundService
{
    /// <summary>Leaves startup (migrations, seeding) to finish first.</summary>
    private static readonly TimeSpan InitialDelay = TimeSpan.FromMinutes(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!options.Value.Enabled)
        {
            return;
        }

        try
        {
            await Task.Delay(InitialDelay, timeProvider, stoppingToken);

            using var timer = new PeriodicTimer(options.Value.Interval, timeProvider);
            do
            {
                await RunOnceAsync(stoppingToken);
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
        {
        }
    }

    private async Task RunOnceAsync(CancellationToken cancellationToken)
    {
        try
        {
            await using var scope = scopeFactory.CreateAsyncScope();
            var result = await scope.ServiceProvider.GetRequiredService<MaintenanceRunner>().RunAsync(cancellationToken);
            logger.LogInformation(
                "Maintenance removed {Tokens} token(s), {Authorizations} authorization(s), {Sessions} ended session(s) and {AuditLogs} audit event(s).",
                result.TokensPruned, result.AuthorizationsPruned, result.SessionsDeleted, result.AuditLogsDeleted);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            logger.LogError(exception, "Maintenance pass failed; retrying at the next interval.");
        }
    }
}
