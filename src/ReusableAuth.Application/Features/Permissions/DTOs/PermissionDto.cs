namespace ReusableAuth.Application.Features.Permissions.DTOs;

/// <summary>A permission. <see cref="ClientId"/> is null for ReusableAuth's own platform permissions.</summary>
public sealed record PermissionDto(
    Guid Id,
    string Name,
    string? Description,
    string? ClientId,
    bool IsPlatform,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? UpdatedAtUtc);
