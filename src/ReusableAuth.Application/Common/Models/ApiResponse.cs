namespace ReusableAuth.Application.Common.Models;

/// <summary>A single error entry. <see cref="Field"/> is null for errors not tied to an input field.</summary>
public sealed record ApiError(string? Field, string Message);

/// <summary>Standard envelope for every management API response.</summary>
public sealed class ApiResponse<T>
{
    public const string DefaultSuccessMessage = "Operation completed successfully.";

    public bool Success { get; init; }

    public string Message { get; init; } = string.Empty;

    public T? Data { get; init; }

    public IReadOnlyList<ApiError>? Errors { get; init; }

    public static ApiResponse<T> Ok(T data, string message = DefaultSuccessMessage) =>
        new() { Success = true, Message = message, Data = data };

    public static ApiResponse<T> Fail(string message, IReadOnlyList<ApiError>? errors = null) =>
        new() { Success = false, Message = message, Errors = errors };
}

/// <summary>Shortcuts for responses that carry no data.</summary>
public static class ApiResponse
{
    public static ApiResponse<object> Ok(string message = ApiResponse<object>.DefaultSuccessMessage) =>
        new() { Success = true, Message = message };

    public static ApiResponse<object> Fail(string message, IReadOnlyList<ApiError>? errors = null) =>
        ApiResponse<object>.Fail(message, errors);
}
