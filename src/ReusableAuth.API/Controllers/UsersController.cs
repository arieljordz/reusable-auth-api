using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Permissions.Commands;
using ReusableAuth.Application.Features.Users.DTOs;
using ReusableAuth.Application.Features.Users.Queries;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.API.Controllers;

[Authorize]
public sealed class UsersController : ApiControllerBase
{
    /// <summary>Profile of the signed-in user, with their roles and platform permissions.</summary>
    [HttpGet("me")]
    [ProducesResponseType<ApiResponse<CurrentUserDto>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> GetMe(CancellationToken cancellationToken)
    {
        var user = await Sender.Send(new GetCurrentUserQuery(), cancellationToken);
        return Ok(ApiResponse<CurrentUserDto>.Ok(user));
    }

    /// <summary>Lists user accounts, ordered by email. <c>search</c> matches the start of the email or a name.</summary>
    [HttpGet]
    [Authorize(Policy = PlatformPermissions.UsersView)]
    [ProducesResponseType<ApiResponse<PagedResult<UserSummaryDto>>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> List([FromQuery] ListUsersQuery query, CancellationToken cancellationToken) =>
        Ok(ApiResponse<PagedResult<UserSummaryDto>>.Ok(await Sender.Send(query, cancellationToken)));

    /// <summary>An account with its roles, direct permissions and effective platform permissions.</summary>
    [HttpGet("{id:guid}")]
    [Authorize(Policy = PlatformPermissions.UsersView)]
    [ProducesResponseType<ApiResponse<UserDetailsDto>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Get(Guid id, CancellationToken cancellationToken) =>
        Ok(ApiResponse<UserDetailsDto>.Ok(await Sender.Send(new GetUserQuery(id), cancellationToken)));

    /// <summary>Grants a permission to the user directly, on top of their roles.</summary>
    [HttpPost("{id:guid}/permissions")]
    [Authorize(Policy = PlatformPermissions.PermissionsAssign)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> GrantPermission(Guid id, PermissionGrantRequest request, CancellationToken cancellationToken)
    {
        var granted = await Sender.Send(new GrantUserPermissionCommand(id, request.PermissionId), cancellationToken);
        return Ok(ApiResponse.Ok(granted ? "Permission granted to the user." : "The user already has this permission directly."));
    }

    /// <summary>Revokes a permission granted to the user directly. Permissions from roles are not affected.</summary>
    [HttpDelete("{id:guid}/permissions/{permissionId:guid}")]
    [Authorize(Policy = PlatformPermissions.PermissionsAssign)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> RevokePermission(Guid id, Guid permissionId, CancellationToken cancellationToken)
    {
        await Sender.Send(new RevokeUserPermissionCommand(id, permissionId), cancellationToken);
        return Ok(ApiResponse.Ok("Permission revoked from the user."));
    }
}
