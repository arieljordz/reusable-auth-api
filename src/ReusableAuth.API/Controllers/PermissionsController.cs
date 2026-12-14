using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Permissions.Commands;
using ReusableAuth.Application.Features.Permissions.DTOs;
using ReusableAuth.Application.Features.Permissions.Queries;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.API.Controllers;

/// <summary>
/// Platform permissions (read-only, they guard this API) and permissions of client applications, which those
/// applications receive in access tokens with the "permissions" scope. Grant them with the role and user endpoints.
/// </summary>
[Authorize]
public sealed class PermissionsController : ApiControllerBase
{
    /// <summary>Lists permissions, ordered by client application, then name.</summary>
    [HttpGet]
    [Authorize(Policy = PlatformPermissions.PermissionsView)]
    [ProducesResponseType<ApiResponse<PagedResult<PermissionDto>>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> List([FromQuery] ListPermissionsQuery query, CancellationToken cancellationToken) =>
        Ok(ApiResponse<PagedResult<PermissionDto>>.Ok(await Sender.Send(query, cancellationToken)));

    [HttpGet("{id:guid}")]
    [Authorize(Policy = PlatformPermissions.PermissionsView)]
    [ProducesResponseType<ApiResponse<PermissionDto>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Get(Guid id, CancellationToken cancellationToken) =>
        Ok(ApiResponse<PermissionDto>.Ok(await Sender.Send(new GetPermissionQuery(id), cancellationToken)));

    /// <summary>Creates a permission of a registered client application.</summary>
    [HttpPost]
    [Authorize(Policy = PlatformPermissions.PermissionsCreate)]
    [ProducesResponseType<ApiResponse<PermissionDto>>(StatusCodes.Status201Created)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Create(CreatePermissionCommand command, CancellationToken cancellationToken)
    {
        var permission = await Sender.Send(command, cancellationToken);
        return CreatedAtAction(nameof(Get), new { id = permission.Id }, ApiResponse<PermissionDto>.Ok(permission, "Permission created."));
    }

    /// <summary>
    /// Renames an application permission or changes its description. Platform permissions cannot be changed (409).
    /// The application sees the new name in the next access tokens it receives.
    /// </summary>
    [HttpPut("{id:guid}")]
    [Authorize(Policy = PlatformPermissions.PermissionsUpdate)]
    [ProducesResponseType<ApiResponse<PermissionDto>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status409Conflict)]
    public async Task<IActionResult> Update(Guid id, PermissionRequest request, CancellationToken cancellationToken)
    {
        var permission = await Sender.Send(new UpdatePermissionCommand(id, request.Name, request.Description), cancellationToken);
        return Ok(ApiResponse<PermissionDto>.Ok(permission, "Permission updated."));
    }

    public sealed record PermissionRequest(string Name, string? Description);
}
