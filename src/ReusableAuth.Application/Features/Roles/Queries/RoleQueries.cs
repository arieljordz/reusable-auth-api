using Mapster;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Common.Validation;
using ReusableAuth.Application.Features.Permissions;
using ReusableAuth.Application.Features.Permissions.DTOs;
using ReusableAuth.Application.Features.Roles.DTOs;
using ReusableAuth.Application.Features.Users.DTOs;

namespace ReusableAuth.Application.Features.Roles.Queries;

/// <summary>Roles ordered by name; <paramref name="Search"/> matches the start of the name.</summary>
public sealed record ListRolesQuery(string? Search = null, int Page = 1, int PageSize = PageRequest.DefaultPageSize)
    : IQuery<PagedResult<RoleDto>>, IPagedQuery;

public sealed record GetRoleQuery(Guid RoleId) : IQuery<RoleDetailsDto>;

/// <summary>Members of a role, ordered by email.</summary>
public sealed record ListRoleMembersQuery(Guid RoleId, int Page = 1, int PageSize = PageRequest.DefaultPageSize)
    : IQuery<PagedResult<UserSummaryDto>>, IPagedQuery
{
    string? IPagedQuery.Search => null;
}

internal sealed class ListRolesQueryHandler(IRoleService roles, TypeAdapterConfig mapping)
    : IQueryHandler<ListRolesQuery, PagedResult<RoleDto>>
{
    public async Task<PagedResult<RoleDto>> Handle(ListRolesQuery request, CancellationToken cancellationToken)
    {
        var page = await roles.ListAsync(request.Search, request.ToPageRequest(), cancellationToken);
        return page.Map(role => role.Adapt<RoleDto>(mapping));
    }
}

internal sealed class GetRoleQueryHandler(IRoleService roles, IPermissionRepository permissions, TypeAdapterConfig mapping)
    : IQueryHandler<GetRoleQuery, RoleDetailsDto>
{
    public async Task<RoleDetailsDto> Handle(GetRoleQuery request, CancellationToken cancellationToken)
    {
        var role = await roles.FindAsync(request.RoleId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.RoleNotFound);
        var granted = await permissions.GetRolePermissionsAsync(role.Id, cancellationToken);

        return new RoleDetailsDto(
            role.Id, role.Name, role.Description, role.IsSystemRole, role.UserCount, role.CreatedAtUtc, role.UpdatedAtUtc,
            [.. granted.Select(p => p.Adapt<PermissionDto>(mapping))]);
    }
}

internal sealed class ListRoleMembersQueryHandler(IRoleService roles, TypeAdapterConfig mapping)
    : IQueryHandler<ListRoleMembersQuery, PagedResult<UserSummaryDto>>
{
    public async Task<PagedResult<UserSummaryDto>> Handle(ListRoleMembersQuery request, CancellationToken cancellationToken)
    {
        _ = await roles.FindAsync(request.RoleId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.RoleNotFound);
        var page = await roles.ListMembersAsync(request.RoleId, request.ToPageRequest(), cancellationToken);
        return page.Map(user => user.Adapt<UserSummaryDto>(mapping));
    }
}
