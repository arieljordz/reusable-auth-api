using ReusableAuth.Application.Features.Permissions.DTOs;

namespace ReusableAuth.Application.Features.Roles.DTOs;

/// <summary>A role. System roles (SuperAdmin, Admin, Manager, User) cannot be renamed or deleted.</summary>
public sealed record RoleDto(
    Guid Id,
    string Name,
    string? Description,
    bool IsSystemRole,
    int UserCount,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? UpdatedAtUtc);

/// <summary>
/// A role and the permissions granted to it. SuperAdmin also holds every platform permission implicitly, without
/// them being listed.
/// </summary>
public sealed record RoleDetailsDto(
    Guid Id,
    string Name,
    string? Description,
    bool IsSystemRole,
    int UserCount,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? UpdatedAtUtc,
    IReadOnlyList<PermissionDto> Permissions);
