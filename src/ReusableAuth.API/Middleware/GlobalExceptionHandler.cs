using Microsoft.AspNetCore.Diagnostics;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.API.Middleware;

/// <summary>
/// Turns exceptions into the standard <see cref="ApiResponse{T}"/> error envelope.
/// Unexpected exceptions are logged in full but clients only receive a generic message.
/// </summary>
public sealed class GlobalExceptionHandler(ILogger<GlobalExceptionHandler> logger) : IExceptionHandler
{
    public const string UnexpectedErrorMessage = "An unexpected error occurred.";

    public async ValueTask<bool> TryHandleAsync(
        HttpContext httpContext,
        Exception exception,
        CancellationToken cancellationToken)
    {
        if (exception is OperationCanceledException && httpContext.RequestAborted.IsCancellationRequested)
        {
            // The client went away; there is nobody to answer.
            logger.LogInformation("Request {Method} {Path} was cancelled by the client.",
                httpContext.Request.Method, httpContext.Request.Path);
            return true;
        }

        var (statusCode, response) = Map(exception);

        if (statusCode >= StatusCodes.Status500InternalServerError)
        {
            logger.LogError(exception, "Unhandled exception for {Method} {Path}. TraceId: {TraceId}",
                httpContext.Request.Method, httpContext.Request.Path, httpContext.TraceIdentifier);
        }
        else
        {
            logger.LogWarning("Request {Method} {Path} failed with {StatusCode}: {Reason}",
                httpContext.Request.Method, httpContext.Request.Path, statusCode, exception.GetType().Name);
        }

        httpContext.Response.StatusCode = statusCode;
        await httpContext.Response.WriteAsJsonAsync(response, cancellationToken);
        return true;
    }

    private static (int StatusCode, ApiResponse<object> Response) Map(Exception exception) => exception switch
    {
        ValidationException validation =>
            (StatusCodes.Status400BadRequest, ApiResponse.Fail(validation.Message, validation.Errors)),
        UnauthorizedException unauthorized =>
            (StatusCodes.Status401Unauthorized, ApiResponse.Fail(unauthorized.Message)),
        NotFoundException notFound =>
            (StatusCodes.Status404NotFound, ApiResponse.Fail(notFound.Message)),
        ConflictException conflict =>
            (StatusCodes.Status409Conflict, ApiResponse.Fail(conflict.Message)),
        ForbiddenAccessException forbidden =>
            (StatusCodes.Status403Forbidden, ApiResponse.Fail(forbidden.Message)),
        BadHttpRequestException badRequest =>
            (badRequest.StatusCode, ApiResponse.Fail("The request is invalid.")),
        _ =>
            (StatusCodes.Status500InternalServerError, ApiResponse.Fail(UnexpectedErrorMessage)),
    };
}
