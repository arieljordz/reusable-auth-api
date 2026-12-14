using System.Net;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.AuditLogs;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Entities;
using ReusableAuth.Infrastructure.Persistence.Context;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Auditing;

[Collection(ApiCollection.Name)]
public sealed class AuditLogTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Logins_AreAuditedWithOutcomeAndWithoutSecrets()
    {
        var (email, userId) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email, "Wr0ng!Passw0rd#x")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.LoginAsync(email)).StatusCode);

        var logs = await LogsForAsync(userId);
        var failed = Assert.Single(logs, l => l.EventType == AuditEvents.LoginFailed);
        Assert.False(failed.Succeeded);
        Assert.Contains("invalid_credentials", failed.Details);
        var succeeded = Assert.Single(logs, l => l.EventType == AuditEvents.LoginSucceeded);
        Assert.True(succeeded.Succeeded);
        Assert.Equal(AuditTargets.Session, succeeded.TargetType);

        Assert.All(logs, log =>
        {
            Assert.DoesNotContain("Passw0rd", log.Details ?? string.Empty);
            Assert.DoesNotContain(email, log.Details ?? string.Empty);
        });
    }

    [Fact]
    public async Task UnknownEmail_IsAuditedWithoutTheAddress()
    {
        using var client = factory.CreateBrowserClient();
        var email = AuthApi.NewEmail();
        var since = DateTimeOffset.UtcNow.AddSeconds(-1);

        Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email)).StatusCode);

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var recent = await db.AuditLogs
            .Where(l => l.EventType == AuditEvents.LoginFailed && l.OccurredAtUtc >= since && l.UserId == null)
            .ToListAsync(Ct);
        Assert.Contains(recent, l => l.Details!.Contains("unknown_account"));
        Assert.DoesNotContain(recent, l => (l.Details ?? string.Empty).Contains(email) || (l.UserAgent ?? string.Empty).Contains(email));
    }

    [Fact]
    public async Task RepeatedFailures_AuditTheLockout_WhileTheCallerSeesTheSameError()
    {
        var (email, userId) = await factory.CreateVerifiedUserAsync();
        using var client = factory.CreateBrowserClient();

        for (var attempt = 0; attempt < 6; attempt++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await client.LoginAsync(email, "Wr0ng!Passw0rd#x")).StatusCode);
        }

        var logs = await LogsForAsync(userId);
        Assert.Single(logs, l => l.EventType == AuditEvents.AccountLockedOut);
        Assert.Contains(logs, l => l.EventType == AuditEvents.LoginFailed && l.Details!.Contains("locked_out"));
    }

    [Fact]
    public async Task AccountChanges_AreAudited()
    {
        var (client, email, userId) = await factory.SignedInUserAsync();
        using var cleanup = client;

        var change = await client.PostAsync("/api/v1/auth/change-password",
            new { currentPassword = AuthApi.Password, newPassword = "N3w!Passw0rd#Long" });
        Assert.Equal(HttpStatusCode.OK, change.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.PostAsync("/api/v1/auth/logout")).StatusCode);

        var events = (await LogsForAsync(userId)).Select(l => l.EventType).ToList();
        Assert.Contains(AuditEvents.Registered, events);
        Assert.Contains(AuditEvents.EmailVerified, events);
        Assert.Contains(AuditEvents.PasswordChanged, events);
        Assert.Contains(AuditEvents.Logout, events);
        Assert.DoesNotContain(events, e => e.Contains(email, StringComparison.Ordinal));
    }

    [Fact]
    public async Task AuditLogEndpoint_RequiresTheAuditLogsViewPermission()
    {
        using var anonymous = factory.CreateBrowserClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/api/v1/audit-logs", Ct)).StatusCode);

        var (user, _, userId) = await factory.SignedInUserAsync();
        using var cleanup = user;
        Assert.Equal(HttpStatusCode.Forbidden, (await user.GetAsync("/api/v1/audit-logs", Ct)).StatusCode);

        // The refusal itself is a security event.
        var denied = Assert.Single(await LogsForAsync(userId), l => l.EventType == AuditEvents.AccessDenied);
        Assert.False(denied.Succeeded);
        Assert.Equal(userId, denied.ActorId);
        Assert.Contains(PlatformPermissions.AuditLogsView, denied.Details);
    }

    [Fact]
    public async Task AuditLogEndpoint_ListsAndFiltersEvents()
    {
        var (email, userId) = await factory.CreateVerifiedUserAsync();
        using (var other = factory.CreateBrowserClient())
        {
            Assert.Equal(HttpStatusCode.OK, (await other.LoginAsync(email)).StatusCode);
        }

        var (auditor, _) = await factory.SignedInWithPermissionsAsync(PlatformPermissions.AuditLogsView);
        using var cleanup = auditor;

        var response = await auditor.GetAsync(
            $"/api/v1/audit-logs?userId={userId}&eventType={AuditEvents.LoginSucceeded}&pageSize=5", Ct);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var page = (await response.ReadApiAsync<PagedResult<AuditLogDto>>()).Data!;
        var entry = Assert.Single(page.Items);
        Assert.Equal(userId, entry.UserId);
        Assert.Equal(AuditEvents.LoginSucceeded, entry.EventType);
        Assert.Equal("false", entry.Details!["persistent"]);
        Assert.Equal(1, page.TotalCount);
    }

    [Fact]
    public async Task AuditLogEndpoint_RejectsAnInvertedTimeRange()
    {
        var (auditor, _) = await factory.SignedInWithPermissionsAsync(PlatformPermissions.AuditLogsView);
        using var cleanup = auditor;

        var response = await auditor.GetAsync("/api/v1/audit-logs?from=2026-12-14T00:00:00Z&to=2026-12-13T00:00:00Z", Ct);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task AdministrativeChanges_RecordTheActor()
    {
        var (admin, adminId) = await factory.SignedInWithPermissionsAsync(PlatformPermissions.RolesCreate);
        using var cleanup = admin;

        var role = await admin.CreateRoleAsync();

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var created = await db.AuditLogs.SingleAsync(
            l => l.EventType == AuditEvents.RoleCreated && l.TargetId == role.Id.ToString(), Ct);
        Assert.Equal(adminId, created.ActorId);
        Assert.Equal(AuditTargets.Role, created.TargetType);
        Assert.Contains(role.Name, created.Details);
    }

    [Fact]
    public async Task PermissionGrantAndRevoke_AreEachAuditedOnce()
    {
        var (admin, _) = await factory.SignedInWithPermissionsAsync(
            PlatformPermissions.RolesCreate, PlatformPermissions.PermissionsCreate, PlatformPermissions.PermissionsAssign);
        using var cleanup = admin;
        var role = await admin.CreateRoleAsync();
        var permission = await admin.CreatePermissionAsync(TestClients.Spa);

        Assert.Equal(HttpStatusCode.OK, (await admin.GrantToRoleAsync(role.Id, permission.Id)).StatusCode);
        Assert.Equal(HttpStatusCode.OK,
            (await admin.DeleteAsync($"/api/v1/roles/{role.Id}/permissions/{permission.Id}", Ct)).StatusCode);

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        var events = await db.AuditLogs
            .Where(l => l.TargetId == permission.Id.ToString())
            .OrderBy(l => l.OccurredAtUtc).Select(l => l.EventType)
            .ToListAsync(Ct);
        Assert.Equal([AuditEvents.PermissionCreated, AuditEvents.PermissionGranted, AuditEvents.PermissionRevoked], events);
    }

    [Fact]
    public async Task EscalationAttempts_AreAudited()
    {
        var (admin, adminId) = await factory.SignedInWithRolesAsync(SystemRoles.Admin);
        using var cleanup = admin;
        var (_, targetId) = await factory.CreateVerifiedUserAsync();
        var superAdminRoleId = await factory.RoleIdAsync(SystemRoles.SuperAdmin);

        var response = await admin.AddMemberAsync(superAdminRoleId, targetId);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var denied = Assert.Single(await LogsForAsync(targetId), l => l.EventType == AuditEvents.EscalationDenied);
        Assert.Equal(adminId, denied.ActorId);
        Assert.Equal(superAdminRoleId.ToString(), denied.TargetId);
    }

    [Fact]
    public async Task RefreshTokenReuse_IsAudited()
    {
        var (browser, userId, _, tokens) = await factory.SignInWithCodeFlowAsync();
        using var cleanup = browser;
        Assert.NotNull((await browser.RefreshAsync(TestClients.Spa, tokens.RefreshToken!)).RefreshToken);

        Assert.Equal("invalid_grant", (await browser.RefreshAsync(TestClients.Spa, tokens.RefreshToken!)).Error);

        var logs = await LogsForAsync(userId);
        var reuse = Assert.Single(logs, l => l.EventType == AuditEvents.TokenReuse);
        Assert.Equal(TestClients.Spa, reuse.ClientId);
        Assert.Contains("refresh_token", reuse.Details);
        Assert.Contains(logs, l => l.EventType == AuditEvents.ClientSignIn && l.Succeeded && l.ClientId == TestClients.Spa);
    }

    [Fact]
    public async Task ClientCredentialsTokens_AreAudited()
    {
        using var client = factory.CreateBrowserClient();
        var since = DateTimeOffset.UtcNow.AddSeconds(-1);

        var token = await client.TokenRequestAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "client_credentials",
            ["client_id"] = TestClients.Service,
            ["client_secret"] = TestClients.ServiceSecret,
        });
        Assert.NotNull(token.AccessToken);

        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        Assert.True(await db.AuditLogs.AnyAsync(
            l => l.EventType == AuditEvents.ClientCredentialsIssued && l.ClientId == TestClients.Service && l.OccurredAtUtc >= since, Ct));
    }

    private async Task<List<AuditLog>> LogsForAsync(Guid userId)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
        return await db.AuditLogs.Where(l => l.UserId == userId).OrderBy(l => l.OccurredAtUtc).ToListAsync(Ct);
    }
}
