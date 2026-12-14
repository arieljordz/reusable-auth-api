using FluentValidation;
using Mapster;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Common.Validation;
using ReusableAuth.Application.Features.Permissions;
using ReusableAuth.Application.Features.Permissions.DTOs;
using ReusableAuth.Application.Features.Users.DTOs;

namespace ReusableAuth.Application.Features.Users.Queries;

/// <summary>User accounts ordered by email; <paramref name="Search"/> matches the start of the email or a name.</summary>
public sealed record ListUsersQuery(string? Search = null, int Page = 1, int PageSize = PageRequest.DefaultPageSize)
    : IQuery<PagedResult<UserSummaryDto>>, IPagedQuery;

/// <summary>One account with its roles and permissions.</summary>
public sealed record GetUserQuery(Guid UserId) : IQuery<UserDetailsDto>;

internal sealed class ListUsersQueryHandler(IIdentityService identityService, TypeAdapterConfig mapping)
    : IQueryHandler<ListUsersQuery, PagedResult<UserSummaryDto>>
{
    public async Task<PagedResult<UserSummaryDto>> Handle(ListUsersQuery request, CancellationToken cancellationToken)
    {
        var page = await identityService.ListUsersAsync(request.Search, request.ToPageRequest(), cancellationToken);
        return page.Map(user => user.Adapt<UserSummaryDto>(mapping));
    }
}

internal sealed class GetUserQueryHandler(
    IIdentityService identityService,
    IPermissionService permissionService,
    IPermissionRepository permissions,
    TypeAdapterConfig mapping) : IQueryHandler<GetUserQuery, UserDetailsDto>
{
    public async Task<UserDetailsDto> Handle(GetUserQuery request, CancellationToken cancellationToken)
    {
        var user = await identityService.FindByIdAsync(request.UserId, cancellationToken)
            ?? throw new NotFoundException(PermissionMessages.UserNotFound);
        var authority = await permissionService.GetAuthorityAsync(user.Id, cancellationToken);
        var direct = await permissions.GetUserPermissionsAsync(user.Id, cancellationToken);

        return new UserDetailsDto(
            user.Id, user.Email, user.FirstName, user.LastName, user.EmailConfirmed, user.Status,
            user.CreatedAtUtc, user.LastLoginAtUtc,
            [.. authority.Roles.Order(StringComparer.Ordinal)],
            [.. direct.Select(p => p.Adapt<PermissionDto>(mapping))],
            [.. authority.Permissions.Order(StringComparer.Ordinal)]);
    }
}

public sealed class ListUsersQueryValidator : AbstractValidator<ListUsersQuery>
{
    public ListUsersQueryValidator() => this.ValidatePaging();
}
