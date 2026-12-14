using ReusableAuth.Application.Features.Permissions.DTOs;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Users.DTOs;

public sealed record UserSummaryDto(
    Guid Id,
    string Email,
    string? FirstName,
    string? LastName,
    bool EmailConfirmed,
    AccountStatus Status,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? LastLoginAtUtc);

/// <param name="Roles">Role names.</param>
/// <param name="DirectPermissions">Permissions granted to the user directly, not through roles.</param>
/// <param name="PlatformPermissions">Every platform permission the user holds now, through roles or directly.</param>
public sealed record UserDetailsDto(
    Guid Id,
    string Email,
    string? FirstName,
    string? LastName,
    bool EmailConfirmed,
    AccountStatus Status,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? LastLoginAtUtc,
    IReadOnlyList<string> Roles,
    IReadOnlyList<PermissionDto> DirectPermissions,
    IReadOnlyList<string> PlatformPermissions);
