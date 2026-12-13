using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ReusableAuth.Infrastructure;

namespace ReusableAuth.UnitTests.Infrastructure;

public sealed class IdentityOptionsTests
{
    private static IdentityOptions Resolve(Dictionary<string, string?>? settings = null)
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(settings ?? []).Build();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(configuration);
        services.AddLogging();
        services.AddInfrastructure();

        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<IdentityOptions>>().Value;
    }

    [Fact]
    public void Defaults_EnforcePasswordPolicyLockoutAndEmailRules()
    {
        var options = Resolve();

        Assert.Equal(12, options.Password.RequiredLength);
        Assert.Equal(4, options.Password.RequiredUniqueChars);
        Assert.True(options.Password.RequireDigit);
        Assert.True(options.Password.RequireLowercase);
        Assert.True(options.Password.RequireUppercase);
        Assert.True(options.Password.RequireNonAlphanumeric);

        Assert.True(options.Lockout.AllowedForNewUsers);
        Assert.Equal(5, options.Lockout.MaxFailedAccessAttempts);
        Assert.Equal(TimeSpan.FromMinutes(15), options.Lockout.DefaultLockoutTimeSpan);

        Assert.True(options.User.RequireUniqueEmail);
        Assert.True(options.SignIn.RequireConfirmedEmail);
    }

    [Fact]
    public void StricterConfiguration_IsApplied()
    {
        var options = Resolve(new()
        {
            ["Identity:Password:RequiredLength"] = "16",
            ["Identity:Lockout:MaxFailedAccessAttempts"] = "3",
            ["Identity:Lockout:DefaultLockoutTimeSpan"] = "01:00:00",
        });

        Assert.Equal(16, options.Password.RequiredLength);
        Assert.Equal(3, options.Lockout.MaxFailedAccessAttempts);
        Assert.Equal(TimeSpan.FromHours(1), options.Lockout.DefaultLockoutTimeSpan);
    }

    [Theory]
    [InlineData("Identity:Password:RequiredLength", "6")]
    [InlineData("Identity:Password:RequireDigit", "false")]
    [InlineData("Identity:Password:RequireNonAlphanumeric", "false")]
    [InlineData("Identity:Lockout:AllowedForNewUsers", "false")]
    [InlineData("Identity:Lockout:MaxFailedAccessAttempts", "50")]
    [InlineData("Identity:Lockout:DefaultLockoutTimeSpan", "00:01:00")]
    [InlineData("Identity:User:RequireUniqueEmail", "false")]
    [InlineData("Identity:SignIn:RequireConfirmedEmail", "false")]
    public void WeakerConfiguration_IsRejected(string key, string value)
    {
        Assert.Throws<OptionsValidationException>(() => Resolve(new() { [key] = value }));
    }
}
