using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Users.Queries;

/// <summary>Profile of the signed-in user. <c>Permissions</c> lists the platform permissions they hold now.</summary>
public sealed record CurrentUserDto(
    Guid Id,
    string Email,
    string? FirstName,
    string? LastName,
    bool EmailConfirmed,
    AccountStatus Status,
    IReadOnlyList<string> Roles,
    IReadOnlyList<string> Permissions,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? LastLoginAtUtc);

public sealed record GetCurrentUserQuery : IQuery<CurrentUserDto>;

internal sealed class GetCurrentUserQueryHandler(
    IIdentityService identityService,
    IPermissionService permissionService,
    IRequestContext requestContext) : IQueryHandler<GetCurrentUserQuery, CurrentUserDto>
{
    public async Task<CurrentUserDto> Handle(GetCurrentUserQuery request, CancellationToken cancellationToken)
    {
        var userId = requestContext.RequireUserId();
        var user = await identityService.FindByIdAsync(userId, cancellationToken)
            ?? throw new UnauthorizedException();
        var authority = await permissionService.GetAuthorityAsync(userId, cancellationToken);

        return new CurrentUserDto(
            user.Id, user.Email, user.FirstName, user.LastName, user.EmailConfirmed, user.Status,
            [.. authority.Roles.Order(StringComparer.Ordinal)],
            [.. authority.Permissions.Order(StringComparer.Ordinal)],
            user.CreatedAtUtc, user.LastLoginAtUtc);
    }
}
