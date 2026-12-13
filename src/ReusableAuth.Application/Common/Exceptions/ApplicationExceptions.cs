using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.Application.Common.Exceptions;

/// <summary>
/// Expected failures raised by use cases. The API maps each type to an HTTP status code;
/// their messages are safe to return to clients, so never put sensitive data in them.
/// </summary>
public abstract class AppException(string message) : Exception(message);

/// <summary>Request input failed validation (400).</summary>
public sealed class ValidationException(IReadOnlyList<ApiError> errors)
    : AppException("Validation failed.")
{
    public IReadOnlyList<ApiError> Errors { get; } = errors;

    public static ValidationException For(string field, string message) => new([new ApiError(field, message)]);
}

/// <summary>The caller is not authenticated or the credentials are wrong (401).</summary>
public sealed class UnauthorizedException(string message = "Authentication is required.") : AppException(message);

/// <summary>The requested resource does not exist (404).</summary>
public sealed class NotFoundException(string message) : AppException(message);

/// <summary>The request conflicts with the current state, such as a duplicate (409).</summary>
public sealed class ConflictException(string message) : AppException(message);

/// <summary>The caller is authenticated but not allowed to perform the action (403).</summary>
public sealed class ForbiddenAccessException(string message = "You do not have permission to perform this action.")
    : AppException(message);
