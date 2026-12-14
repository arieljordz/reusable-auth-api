using ReusableAuth.Application.Common.Authorization;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.UnitTests.Application.Authorization;

public sealed class AdministrationRulesTests
{
    private static UserAuthority Authority(string[] roles, string[]? permissions = null, bool isActive = true) =>
        new(isActive, roles.ToHashSet(StringComparer.Ordinal),
            (permissions ?? (roles.Contains(SystemRoles.SuperAdmin) ? [.. PlatformPermissions.All] : [])).ToHashSet(StringComparer.Ordinal));

    private static readonly UserAuthority SuperAdmin = Authority([SystemRoles.SuperAdmin]);
    private static readonly UserAuthority Admin = Authority([SystemRoles.Admin], [.. PlatformPermissions.All]);
    private static readonly UserAuthority PlainUser = Authority([SystemRoles.User]);

    [Theory]
    [InlineData(SystemRoles.SuperAdmin)]
    [InlineData(SystemRoles.Admin)]
    public void AdministrativeRoles_AreManagedOnlyBySuperAdmin(string role)
    {
        Assert.Null(AdministrationRules.CanManageRole(SuperAdmin, role));
        Assert.Equal(AdministrationRules.AdministrativeRoleMessage, AdministrationRules.CanManageRole(Admin, role));
    }

    [Theory]
    [InlineData(SystemRoles.Manager)]
    [InlineData(SystemRoles.User)]
    [InlineData("Editors")]
    public void OtherRoles_CanBeManagedByAdmin(string role) =>
        Assert.Null(AdministrationRules.CanManageRole(Admin, role));

    [Fact]
    public void Administrators_AreManagedOnlyBySuperAdmin()
    {
        Assert.Equal(AdministrationRules.AdministratorMessage, AdministrationRules.CanManageUser(Admin, Admin));
        Assert.Null(AdministrationRules.CanManageUser(SuperAdmin, Admin));
        Assert.Null(AdministrationRules.CanManageUser(Admin, PlainUser));
    }

    [Fact]
    public void DisabledAdministrator_IsStillProtected()
    {
        var disabledAdmin = Authority([SystemRoles.Admin], [], isActive: false);

        Assert.True(disabledAdmin.HasAdministrativeRole);
        Assert.Equal(AdministrationRules.AdministratorMessage, AdministrationRules.CanManageUser(Admin, disabledAdmin));
    }

    [Fact]
    public void DisabledSuperAdmin_HasNoPowers()
    {
        var disabledSuperAdmin = Authority([SystemRoles.SuperAdmin], [], isActive: false);

        Assert.False(disabledSuperAdmin.IsSuperAdmin);
        Assert.NotNull(AdministrationRules.CanManageRole(disabledSuperAdmin, SystemRoles.Admin));
    }

    [Fact]
    public void Granting_RequiresHoldingEveryPlatformPermission()
    {
        var assigner = Authority([SystemRoles.User], [PlatformPermissions.RolesAssign, PlatformPermissions.UsersView]);

        Assert.Null(AdministrationRules.CanGrant(assigner, [PlatformPermissions.UsersView]));
        Assert.Null(AdministrationRules.CanGrant(assigner, []));
        Assert.Equal(AdministrationRules.UnheldPermissionMessage,
            AdministrationRules.CanGrant(assigner, [PlatformPermissions.UsersView, PlatformPermissions.RolesDelete]));
        Assert.Null(AdministrationRules.CanGrant(SuperAdmin, PlatformPermissions.All));
    }
}
