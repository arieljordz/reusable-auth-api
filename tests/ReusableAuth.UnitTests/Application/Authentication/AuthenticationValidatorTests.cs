using ReusableAuth.Application.Features.Authentication.Commands;
using ReusableAuth.Application.Features.Authentication.Validators;

namespace ReusableAuth.UnitTests.Application.Authentication;

public sealed class AuthenticationValidatorTests
{
    [Fact]
    public void Register_ValidInput_Passes()
    {
        var result = new RegisterCommandValidator().Validate(new RegisterCommand("ada@example.test", "Str0ng!Passw0rd#", "Ada", null));

        Assert.True(result.IsValid);
    }

    [Theory]
    [InlineData("", "Str0ng!Passw0rd#", "Email")]
    [InlineData("not-an-email", "Str0ng!Passw0rd#", "Email")]
    [InlineData("ada@example.test", "", "Password")]
    public void Register_InvalidInput_FailsOnField(string email, string password, string field)
    {
        var result = new RegisterCommandValidator().Validate(new RegisterCommand(email, password, null, null));

        Assert.Contains(result.Errors, e => e.PropertyName == field);
    }

    [Fact]
    public void Register_OverlongValues_Fail()
    {
        var command = new RegisterCommand(
            new string('a', 250) + "@example.test", new string('P', 129), new string('n', 101), new string('n', 101));

        var result = new RegisterCommandValidator().Validate(command);

        Assert.Equal(
            ["Email", "FirstName", "LastName", "Password"],
            result.Errors.Select(e => e.PropertyName).Distinct().Order());
    }

    [Fact]
    public void ChangePassword_SameAsCurrent_Fails()
    {
        var result = new ChangePasswordCommandValidator().Validate(new ChangePasswordCommand("Str0ng!Passw0rd#", "Str0ng!Passw0rd#"));

        var error = Assert.Single(result.Errors);
        Assert.Equal("NewPassword", error.PropertyName);
    }

    [Fact]
    public void ResetPassword_MissingUserAndToken_Fails()
    {
        var result = new ResetPasswordCommandValidator().Validate(new ResetPasswordCommand(Guid.Empty, "", "Str0ng!Passw0rd#"));

        Assert.Equal(["Token", "UserId"], result.Errors.Select(e => e.PropertyName).Order());
    }
}
