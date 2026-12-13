using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using ReusableAuth.API.Middleware;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.UnitTests.Api;

public sealed class GlobalExceptionHandlerTests
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static TheoryData<Exception, int, string> KnownExceptions => new()
    {
        { new NotFoundException("User was not found."), StatusCodes.Status404NotFound, "User was not found." },
        { new ConflictException("Email is already registered."), StatusCodes.Status409Conflict, "Email is already registered." },
        { new ForbiddenAccessException(), StatusCodes.Status403Forbidden, "You do not have permission to perform this action." },
    };

    [Theory]
    [MemberData(nameof(KnownExceptions))]
    public async Task KnownException_MapsToStatusCodeAndMessage(Exception exception, int expectedStatus, string expectedMessage)
    {
        var (context, body) = await HandleAsync(exception);

        Assert.Equal(expectedStatus, context.Response.StatusCode);
        Assert.False(body.Success);
        Assert.Equal(expectedMessage, body.Message);
        Assert.Null(body.Data);
    }

    [Fact]
    public async Task ValidationException_Returns400WithFieldErrors()
    {
        var exception = new ValidationException([new ApiError("email", "A valid email address is required.")]);

        var (context, body) = await HandleAsync(exception);

        Assert.Equal(StatusCodes.Status400BadRequest, context.Response.StatusCode);
        Assert.Equal("Validation failed.", body.Message);
        var error = Assert.Single(body.Errors!);
        Assert.Equal("email", error.Field);
        Assert.Equal("A valid email address is required.", error.Message);
    }

    [Fact]
    public async Task UnexpectedException_Returns500WithoutInternalDetails()
    {
        var exception = new InvalidOperationException("Connection string Server=prod;Password=secret failed");

        var (context, body) = await HandleAsync(exception);

        Assert.Equal(StatusCodes.Status500InternalServerError, context.Response.StatusCode);
        Assert.Equal(GlobalExceptionHandler.UnexpectedErrorMessage, body.Message);
        Assert.Null(body.Errors);
    }

    private static async Task<(HttpContext Context, ApiResponse<object> Body)> HandleAsync(Exception exception)
    {
        var context = new DefaultHttpContext();
        context.Response.Body = new MemoryStream();
        var handler = new GlobalExceptionHandler(NullLogger<GlobalExceptionHandler>.Instance);

        var handled = await handler.TryHandleAsync(context, exception, TestContext.Current.CancellationToken);
        Assert.True(handled);

        context.Response.Body.Position = 0;
        var raw = await new StreamReader(context.Response.Body).ReadToEndAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain("secret", raw, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("StackTrace", raw, StringComparison.OrdinalIgnoreCase);

        var body = JsonSerializer.Deserialize<ApiResponse<object>>(raw, Json)!;
        return (context, body);
    }
}
