using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.Identity;
using ReusableAuth.Infrastructure.Persistence.Context;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Identity;

[Collection(ApiCollection.Name)]
public sealed class IdentityPersistenceTests(ReusableAuthApiFactory factory)
{
    private const string StrongPassword = "Str0ng!Passw0rd#";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static ApplicationUser NewUser(string? email = null)
    {
        var id = Guid.NewGuid().ToString("N");
        return new ApplicationUser { UserName = $"user-{id}", Email = email ?? $"{id}@example.test" };
    }

    [Fact]
    public async Task Database_HasNoPendingMigrations()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        var pending = await context.Database.GetPendingMigrationsAsync(Ct);

        Assert.Empty(pending);
    }

    [Fact]
    public async Task SystemRoles_AreSeededAndFlagged()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var roleManager = scope.ServiceProvider.GetRequiredService<RoleManager<ApplicationRole>>();

        // Other tests create custom roles in the shared database; only the seeded ones are system roles.
        var roles = await roleManager.Roles.Where(r => r.IsSystemRole).OrderBy(r => r.Name).ToListAsync(Ct);

        Assert.Equal(SystemRoles.All.Order(), roles.Select(r => r.Name!));
        Assert.All(roles, role =>
        {
            Assert.True(role.IsSystemRole);
            Assert.False(string.IsNullOrWhiteSpace(role.Description));
            Assert.Equal(role.Name!.ToUpperInvariant(), role.NormalizedName);
        });
    }

    [Theory]
    [InlineData("Sh0rt!pw", "PasswordTooShort")]
    [InlineData("alllowercase123!", "PasswordRequiresUpper")]
    [InlineData("ALLUPPERCASE123!", "PasswordRequiresLower")]
    [InlineData("NoDigitsHere!!ab", "PasswordRequiresDigit")]
    [InlineData("NoSymbols123abcD", "PasswordRequiresNonAlphanumeric")]
    public async Task CreateUser_WeakPassword_IsRejected(string password, string expectedErrorCode)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();

        var result = await userManager.CreateAsync(NewUser(), password);

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, e => e.Code == expectedErrorCode);
    }

    [Fact]
    public async Task CreateUser_StrongPassword_StoresHashAndUtcTimestamps()
    {
        var user = NewUser();
        var before = DateTimeOffset.UtcNow.AddSeconds(-5);

        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var result = await userManager.CreateAsync(user, StrongPassword);
            Assert.True(result.Succeeded, string.Join(", ", result.Errors.Select(e => e.Code)));
        }

        await using (var scope = factory.Services.CreateAsyncScope())
        {
            var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
            var stored = await userManager.FindByIdAsync(user.Id.ToString());

            Assert.NotNull(stored);
            Assert.NotNull(stored.PasswordHash);
            Assert.DoesNotContain(StrongPassword, stored.PasswordHash);
            Assert.True(await userManager.CheckPasswordAsync(stored, StrongPassword));
            Assert.Equal(AccountStatus.Active, stored.Status);
            Assert.False(stored.EmailConfirmed);
            Assert.True(stored.LockoutEnabled);
            Assert.InRange(stored.CreatedAtUtc, before, DateTimeOffset.UtcNow.AddSeconds(5));
            Assert.Equal(TimeSpan.Zero, stored.CreatedAtUtc.Offset);
            Assert.Null(stored.UpdatedAtUtc);

            var createdAt = stored.CreatedAtUtc;
            stored.FirstName = "Ada";
            Assert.True((await userManager.UpdateAsync(stored)).Succeeded);

            Assert.Equal(createdAt, stored.CreatedAtUtc);
            Assert.NotNull(stored.UpdatedAtUtc);
            Assert.True(stored.UpdatedAtUtc >= createdAt);
        }
    }

    [Fact]
    public async Task CreateUser_DuplicateEmailWithDifferentCase_IsRejected()
    {
        var email = $"{Guid.NewGuid():N}@example.test";
        await using var scope = factory.Services.CreateAsyncScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();

        Assert.True((await userManager.CreateAsync(NewUser(email), StrongPassword)).Succeeded);
        var duplicate = await userManager.CreateAsync(NewUser(email.ToUpperInvariant()), StrongPassword);

        Assert.False(duplicate.Succeeded);
        Assert.Contains(duplicate.Errors, e => e.Code == "DuplicateEmail");
    }

    [Fact]
    public async Task Database_RejectsDuplicateNormalizedEmail_EvenWhenIdentityIsBypassed()
    {
        var normalizedEmail = $"{Guid.NewGuid():N}@EXAMPLE.TEST";
        await using var scope = factory.Services.CreateAsyncScope();
        var context = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();

        foreach (var _ in Enumerable.Range(0, 2))
        {
            var user = NewUser();
            user.NormalizedUserName = user.UserName!.ToUpperInvariant();
            user.NormalizedEmail = normalizedEmail;
            context.Users.Add(user);
        }

        await Assert.ThrowsAsync<DbUpdateException>(() => context.SaveChangesAsync(Ct));
    }

    [Fact]
    public async Task Lockout_IsAppliedAfterFiveFailedAttempts()
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var userManager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();
        var user = NewUser();
        Assert.True((await userManager.CreateAsync(user, StrongPassword)).Succeeded);

        for (var attempt = 1; attempt <= 4; attempt++)
        {
            await userManager.AccessFailedAsync(user);
            Assert.False(await userManager.IsLockedOutAsync(user));
        }

        await userManager.AccessFailedAsync(user);

        Assert.True(await userManager.IsLockedOutAsync(user));
        Assert.NotNull(user.LockoutEnd);
        Assert.InRange(user.LockoutEnd.Value,
            DateTimeOffset.UtcNow.AddMinutes(14),
            DateTimeOffset.UtcNow.AddMinutes(16));
    }
}
