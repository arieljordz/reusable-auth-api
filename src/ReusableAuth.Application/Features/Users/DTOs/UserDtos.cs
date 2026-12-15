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

/// <summary>
/// A user with their access: <c>Roles</c> are role names, <c>DirectPermissions</c> are granted to the user directly (not
/// through roles), and <c>PlatformPermissions</c> are every platform permission the user holds now, through roles or directly.
/// </summary>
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
