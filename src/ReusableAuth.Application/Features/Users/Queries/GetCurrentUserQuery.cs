using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.Application.Features.Users.Queries;

/// <summary>Profile of the signed-in user.</summary>
public sealed record CurrentUserDto(
    Guid Id,
    string Email,
    string? FirstName,
    string? LastName,
    bool EmailConfirmed,
    AccountStatus Status,
    IReadOnlyList<string> Roles,
    DateTimeOffset CreatedAtUtc,
    DateTimeOffset? LastLoginAtUtc);

public sealed record GetCurrentUserQuery : IQuery<CurrentUserDto>;

internal sealed class GetCurrentUserQueryHandler(
    IIdentityService identityService,
    IRequestContext requestContext) : IQueryHandler<GetCurrentUserQuery, CurrentUserDto>
{
    public async Task<CurrentUserDto> Handle(GetCurrentUserQuery request, CancellationToken cancellationToken)
    {
        var userId = requestContext.RequireUserId();
        var user = await identityService.FindByIdAsync(userId, cancellationToken)
            ?? throw new UnauthorizedException();
        var roles = await identityService.GetRolesAsync(userId, cancellationToken);

        return new CurrentUserDto(
            user.Id, user.Email, user.FirstName, user.LastName, user.EmailConfirmed, user.Status, roles,
            user.CreatedAtUtc, user.LastLoginAtUtc);
    }
}
