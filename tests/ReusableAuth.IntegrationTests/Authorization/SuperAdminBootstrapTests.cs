using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Infrastructure.Identity;
using ReusableAuth.Infrastructure.Persistence.Context;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Authorization;

/// <summary>
/// Other tests create SuperAdmins in the shared database, so each test runs the bootstrapper inside a transaction that
/// first removes them (where needed) and is rolled back at the end.
/// </summary>
[Collection(ApiCollection.Name)]
public sealed class SuperAdminBootstrapTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private async Task<BootstrapOutcome> RunWithoutSuperAdminsAsync(string email, Func<UserManager<ApplicationUser>, Task>? assert = null)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        // The retrying execution strategy only allows user transactions inside ExecuteAsync.
        return await db.Database.CreateExecutionStrategy().ExecuteAsync(async () =>
        {
            await using var transaction = await db.Database.BeginTransactionAsync(Ct);

            var superAdminRole = await db.Roles.Where(r => r.Name == SystemRoles.SuperAdmin).Select(r => r.Id).SingleAsync(Ct);
            await db.UserRoles.Where(ur => ur.RoleId == superAdminRole).ExecuteDeleteAsync(Ct);

            var outcome = await scope.ServiceProvider.GetRequiredService<SuperAdminBootstrapper>().RunAsync(email, Ct);
            if (assert is not null)
            {
                await assert(scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>());
            }

            await transaction.RollbackAsync(Ct);
            return outcome;
        });
    }

    [Fact]
    public async Task VerifiedAccount_BecomesTheFirstSuperAdmin()
    {
        var (email, userId) = await factory.CreateVerifiedUserAsync();

        var outcome = await RunWithoutSuperAdminsAsync(email, async users =>
            Assert.True(await users.IsInRoleAsync((await users.FindByIdAsync(userId.ToString()))!, SystemRoles.SuperAdmin)));

        Assert.Equal(BootstrapOutcome.Assigned, outcome);
    }

    [Fact]
    public async Task UnverifiedOrUnknownAccount_IsNotPromoted()
    {
        using var client = factory.CreateBrowserClient();
        var unverified = AuthApi.NewEmail();
        await client.RegisterAsync(unverified);

        Assert.Equal(BootstrapOutcome.UserNotEligible, await RunWithoutSuperAdminsAsync(unverified));
        Assert.Equal(BootstrapOutcome.UserNotFound, await RunWithoutSuperAdminsAsync(AuthApi.NewEmail()));
    }

    [Fact]
    public async Task ExistingSuperAdmin_StopsTheBootstrap()
    {
        var (_, existing) = await factory.CreateVerifiedUserAsync();
        await factory.AddToRolesAsync(existing, SystemRoles.SuperAdmin);
        var (email, userId) = await factory.CreateVerifiedUserAsync();

        await using var scope = factory.Services.CreateAsyncScope();
        var outcome = await scope.ServiceProvider.GetRequiredService<SuperAdminBootstrapper>().RunAsync(email, Ct);

        Assert.Equal(BootstrapOutcome.SuperAdminExists, outcome);
        var users = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        Assert.False(await users.IsInRoleAsync((await users.FindByIdAsync(userId.ToString()))!, SystemRoles.SuperAdmin));
    }
}
