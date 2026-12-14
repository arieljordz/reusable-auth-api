using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Permissions.Commands;
using ReusableAuth.Application.Features.Roles.Commands;
using ReusableAuth.Application.Features.Roles.DTOs;
using ReusableAuth.Application.Features.Roles.Queries;
using ReusableAuth.Application.Features.Users.DTOs;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.API.Controllers;

/// <summary>
/// Roles, their members and their permissions. Only a SuperAdmin can change the SuperAdmin and Admin roles or the
/// roles of an administrator, and nobody can hand out platform permissions they do not hold themselves.
/// </summary>
[Authorize]
public sealed class RolesController : ApiControllerBase
{
    /// <summary>Lists roles, ordered by name.</summary>
    [HttpGet]
    [Authorize(Policy = PlatformPermissions.RolesView)]
    [ProducesResponseType<ApiResponse<PagedResult<RoleDto>>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> List([FromQuery] ListRolesQuery query, CancellationToken cancellationToken) =>
        Ok(ApiResponse<PagedResult<RoleDto>>.Ok(await Sender.Send(query, cancellationToken)));

    /// <summary>A role with the permissions granted to it.</summary>
    [HttpGet("{id:guid}")]
    [Authorize(Policy = PlatformPermissions.RolesView)]
    [ProducesResponseType<ApiResponse<RoleDetailsDto>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Get(Guid id, CancellationToken cancellationToken) =>
        Ok(ApiResponse<RoleDetailsDto>.Ok(await Sender.Send(new GetRoleQuery(id), cancellationToken)));

    /// <summary>Creates a role with no permissions.</summary>
    [HttpPost]
    [Authorize(Policy = PlatformPermissions.RolesCreate)]
    [ProducesResponseType<ApiResponse<RoleDto>>(StatusCodes.Status201Created)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Create(CreateRoleCommand command, CancellationToken cancellationToken)
    {
        var role = await Sender.Send(command, cancellationToken);
        return CreatedAtAction(nameof(Get), new { id = role.Id }, ApiResponse<RoleDto>.Ok(role, "Role created."));
    }

    /// <summary>Renames a role or changes its description. System roles cannot be renamed.</summary>
    [HttpPut("{id:guid}")]
    [Authorize(Policy = PlatformPermissions.RolesUpdate)]
    [ProducesResponseType<ApiResponse<RoleDto>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Update(Guid id, RoleRequest request, CancellationToken cancellationToken)
    {
        var role = await Sender.Send(new UpdateRoleCommand(id, request.Name, request.Description), cancellationToken);
        return Ok(ApiResponse<RoleDto>.Ok(role, "Role updated."));
    }

    /// <summary>Deletes a role. System roles and roles that still have members cannot be deleted (409).</summary>
    [HttpDelete("{id:guid}")]
    [Authorize(Policy = PlatformPermissions.RolesDelete)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Delete(Guid id, CancellationToken cancellationToken)
    {
        await Sender.Send(new DeleteRoleCommand(id), cancellationToken);
        return Ok(ApiResponse.Ok("Role deleted."));
    }

    /// <summary>Lists the members of a role, ordered by email.</summary>
    [HttpGet("{id:guid}/users")]
    [Authorize(Policy = PlatformPermissions.RolesView)]
    [ProducesResponseType<ApiResponse<PagedResult<UserSummaryDto>>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> ListMembers(
        Guid id,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = PageRequest.DefaultPageSize,
        CancellationToken cancellationToken = default) =>
        Ok(ApiResponse<PagedResult<UserSummaryDto>>.Ok(
            await Sender.Send(new ListRoleMembersQuery(id, page, pageSize), cancellationToken)));

    /// <summary>Adds a user to the role. Adding a user who already has it succeeds without change.</summary>
    [HttpPost("{id:guid}/users")]
    [Authorize(Policy = PlatformPermissions.RolesAssign)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> AddMember(Guid id, RoleMemberRequest request, CancellationToken cancellationToken)
    {
        var added = await Sender.Send(new AddRoleMemberCommand(id, request.UserId), cancellationToken);
        return Ok(ApiResponse.Ok(added ? "User added to the role." : "The user already has this role."));
    }

    /// <summary>Removes a user from the role. The last SuperAdmin cannot be removed (409).</summary>
    [HttpDelete("{id:guid}/users/{userId:guid}")]
    [Authorize(Policy = PlatformPermissions.RolesAssign)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> RemoveMember(Guid id, Guid userId, CancellationToken cancellationToken)
    {
        await Sender.Send(new RemoveRoleMemberCommand(id, userId), cancellationToken);
        return Ok(ApiResponse.Ok("User removed from the role."));
    }

    /// <summary>Grants a permission to everyone in the role.</summary>
    [HttpPost("{id:guid}/permissions")]
    [Authorize(Policy = PlatformPermissions.PermissionsAssign)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> GrantPermission(Guid id, PermissionGrantRequest request, CancellationToken cancellationToken)
    {
        var granted = await Sender.Send(new GrantRolePermissionCommand(id, request.PermissionId), cancellationToken);
        return Ok(ApiResponse.Ok(granted ? "Permission granted to the role." : "The role already has this permission."));
    }

    /// <summary>Revokes a permission from the role.</summary>
    [HttpDelete("{id:guid}/permissions/{permissionId:guid}")]
    [Authorize(Policy = PlatformPermissions.PermissionsAssign)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> RevokePermission(Guid id, Guid permissionId, CancellationToken cancellationToken)
    {
        await Sender.Send(new RevokeRolePermissionCommand(id, permissionId), cancellationToken);
        return Ok(ApiResponse.Ok("Permission revoked from the role."));
    }

    public sealed record RoleRequest(string Name, string? Description);

    public sealed record RoleMemberRequest(Guid UserId);
}

/// <summary>Body of the grant-permission endpoints.</summary>
public sealed record PermissionGrantRequest(Guid PermissionId);
