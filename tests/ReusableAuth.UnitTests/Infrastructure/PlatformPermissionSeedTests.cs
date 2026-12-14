using ReusableAuth.Domain.Constants;
using ReusableAuth.Infrastructure.Persistence.Seed;

namespace ReusableAuth.UnitTests.Infrastructure;

public sealed class PlatformPermissionSeedTests
{
    [Fact]
    public void EveryPlatformPermission_IsSeededOnceAndGrantedToAdmin()
    {
        var ids = PlatformPermissions.All.Select(PlatformPermissionSeed.IdOf).ToList();

        Assert.Equal(PlatformPermissions.All.Count, PlatformPermissionSeed.Permissions.Length);
        Assert.Equal(ids.Count, ids.Distinct().Count());
        Assert.Equal(PlatformPermissions.All.Count, PlatformPermissionSeed.AdminGrants.Length);
    }
}
