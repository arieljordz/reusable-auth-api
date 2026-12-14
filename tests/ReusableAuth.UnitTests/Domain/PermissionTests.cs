using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Entities;

namespace ReusableAuth.UnitTests.Domain;

public sealed class PermissionTests
{
    [Theory]
    [InlineData("Products.View", true)]
    [InlineData("Orders.Refund.Approve", true)]
    [InlineData("inventory_v2.stock-count", true)]
    [InlineData("Products", false)]
    [InlineData(".View", false)]
    [InlineData("Products.", false)]
    [InlineData("Products..View", false)]
    [InlineData("1Products.View", false)]
    [InlineData("Products.View All", false)]
    [InlineData("Products.*", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Names_AreDotSeparatedSegments(string? name, bool valid) =>
        Assert.Equal(valid, Permission.IsValidName(name));

    [Fact]
    public void Names_HaveAMaximumLength()
    {
        Assert.True(Permission.IsValidName("A." + new string('b', Permission.NameMaxLength - 2)));
        Assert.False(Permission.IsValidName("A." + new string('b', Permission.NameMaxLength - 1)));
    }

    [Fact]
    public void PlatformPermissionNames_AreValid() =>
        Assert.All(PlatformPermissions.All, name => Assert.True(Permission.IsValidName(name), name));

    [Fact]
    public void CreateForClient_MakesAnApplicationPermission()
    {
        var permission = Permission.CreateForClient("ecommerce-app", "Products.View", "  See products  ");

        Assert.NotEqual(Guid.Empty, permission.Id);
        Assert.Equal("ecommerce-app", permission.ClientId);
        Assert.False(permission.IsPlatform);
        Assert.Equal("See products", permission.Description);
    }

    [Theory]
    [InlineData("", "Products.View")]
    [InlineData("ecommerce-app", "Products")]
    public void CreateForClient_RejectsInvalidInput(string clientId, string name) =>
        Assert.Throws<ArgumentException>(() => Permission.CreateForClient(clientId, name, null));

    [Fact]
    public void Update_ChangesNameAndClearsBlankDescription()
    {
        var permission = Permission.CreateForClient("ecommerce-app", "Products.View", "See products");

        permission.Update("Products.Read", " ");

        Assert.Equal("Products.Read", permission.Name);
        Assert.Null(permission.Description);
    }
}
