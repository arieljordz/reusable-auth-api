using ReusableAuth.Application.Features.Permissions.Commands;
using ReusableAuth.Application.Features.Permissions.Queries;
using ReusableAuth.Application.Features.Permissions.Validators;
using ReusableAuth.Application.Features.Roles.Commands;
using ReusableAuth.Application.Features.Roles.Queries;
using ReusableAuth.Application.Features.Roles.Validators;

namespace ReusableAuth.UnitTests.Application.Authorization;

public sealed class AuthorizationValidatorTests
{
    [Theory]
    [InlineData("Editors", true)]
    [InlineData("Content Editors", true)]
    [InlineData("support.tier-2_leads", true)]
    [InlineData("", false)]
    [InlineData("   ", false)]
    [InlineData("2ndLine", false)]
    [InlineData("Admins<script>", false)]
    [InlineData("Ünïcode", false)]
    public void RoleNames_AreChecked(string name, bool valid) =>
        Assert.Equal(valid, new CreateRoleCommandValidator().Validate(new CreateRoleCommand(name, null)).IsValid);

    [Fact]
    public void RoleNameAndDescription_HaveMaximumLengths()
    {
        var validator = new UpdateRoleCommandValidator();

        Assert.False(validator.Validate(new UpdateRoleCommand(Guid.NewGuid(), "R" + new string('x', 64), null)).IsValid);
        Assert.False(validator.Validate(new UpdateRoleCommand(Guid.NewGuid(), "Role", new string('x', 257))).IsValid);
        Assert.True(validator.Validate(new UpdateRoleCommand(Guid.NewGuid(), "R" + new string('x', 63), new string('x', 256))).IsValid);
    }

    [Fact]
    public void AddMember_RequiresUserId() =>
        Assert.False(new AddRoleMemberCommandValidator().Validate(new AddRoleMemberCommand(Guid.NewGuid(), Guid.Empty)).IsValid);

    [Theory]
    [InlineData(1, 20, true)]
    [InlineData(5, 100, true)]
    [InlineData(0, 20, false)]
    [InlineData(1, 0, false)]
    [InlineData(1, 101, false)]
    public void Paging_IsBounded(int page, int pageSize, bool valid) =>
        Assert.Equal(valid, new ListRolesQueryValidator().Validate(new ListRolesQuery(null, page, pageSize)).IsValid);

    [Fact]
    public void Search_HasAMaximumLength() =>
        Assert.False(new ListRolesQueryValidator().Validate(new ListRolesQuery(new string('a', 101))).IsValid);

    [Fact]
    public void CreatePermission_ValidatesClientAndName()
    {
        var validator = new CreatePermissionCommandValidator();

        Assert.True(validator.Validate(new CreatePermissionCommand("ecommerce-app", "Products.View", "See products")).IsValid);
        Assert.Contains(validator.Validate(new CreatePermissionCommand("", "Products.View", null)).Errors, e => e.PropertyName == "ClientId");
        Assert.Contains(validator.Validate(new CreatePermissionCommand("ecommerce-app", "Products", null)).Errors, e => e.PropertyName == "Name");
        Assert.Contains(validator.Validate(new CreatePermissionCommand("ecommerce-app", "Products.View", new string('x', 257))).Errors,
            e => e.PropertyName == "Description");
    }

    [Fact]
    public void ListPermissions_RejectsClientIdWithPlatformFilter()
    {
        var validator = new ListPermissionsQueryValidator();

        Assert.False(validator.Validate(new ListPermissionsQuery(ClientId: "ecommerce-app", Platform: true)).IsValid);
        Assert.True(validator.Validate(new ListPermissionsQuery(ClientId: "ecommerce-app", Platform: false)).IsValid);
        Assert.True(validator.Validate(new ListPermissionsQuery(Platform: true)).IsValid);
    }
}
