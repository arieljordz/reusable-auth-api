using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.UnitTests.Application.Models;

public sealed class FieldNameTests
{
    [Theory]
    [InlineData("Email", "email")]
    [InlineData("Address.PostalCode", "address.postalCode")]
    [InlineData("email", "email")]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void ToCamelCase_FormatsPropertyPaths(string? input, string? expected) =>
        Assert.Equal(expected, FieldName.ToCamelCase(input));
}
