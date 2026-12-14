using Mapster;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Common.Validation;
using ReusableAuth.Application.Features.Permissions.DTOs;

namespace ReusableAuth.Application.Features.Permissions.Queries;

/// <summary>
/// Permissions ordered by application, then name. <paramref name="ClientId"/> limits the list to one application;
/// <paramref name="Platform"/> true lists only platform permissions, false only application ones.
/// </summary>
public sealed record ListPermissionsQuery(
    string? ClientId = null,
    bool? Platform = null,
    string? Search = null,
    int Page = 1,
    int PageSize = PageRequest.DefaultPageSize) : IQuery<PagedResult<PermissionDto>>, IPagedQuery;

public sealed record GetPermissionQuery(Guid PermissionId) : IQuery<PermissionDto>;

internal sealed class ListPermissionsQueryHandler(IPermissionRepository permissions, TypeAdapterConfig mapping)
    : IQueryHandler<ListPermissionsQuery, PagedResult<PermissionDto>>
{
    public async Task<PagedResult<PermissionDto>> Handle(ListPermissionsQuery request, CancellationToken cancellationToken)
    {
        var filter = new PermissionFilter(request.ClientId, request.Platform, request.Search);
        var page = await permissions.ListAsync(filter, request.ToPageRequest(), cancellationToken);
        return page.Map(p => p.Adapt<PermissionDto>(mapping));
    }
}

internal sealed class GetPermissionQueryHandler(IPermissionRepository permissions, TypeAdapterConfig mapping)
    : IQueryHandler<GetPermissionQuery, PermissionDto>
{
    public async Task<PermissionDto> Handle(GetPermissionQuery request, CancellationToken cancellationToken)
    {
        var permission = await permissions.GetAsync(request.PermissionId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.PermissionNotFound);
        return permission.Adapt<PermissionDto>(mapping);
    }
}
