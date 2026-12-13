using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Sessions.Commands;
using ReusableAuth.Application.Features.Sessions.DTOs;
using ReusableAuth.Application.Features.Sessions.Queries;

namespace ReusableAuth.API.Controllers;

/// <summary>The signed-in user's own sessions.</summary>
[Authorize]
public sealed class SessionsController : ApiControllerBase
{
    /// <summary>Lists active sessions, newest first. <c>isCurrent</c> marks the session making the request.</summary>
    [HttpGet]
    [ProducesResponseType<ApiResponse<IReadOnlyList<SessionDto>>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> GetMine(CancellationToken cancellationToken)
    {
        var sessions = await Sender.Send(new GetMySessionsQuery(), cancellationToken);
        return Ok(ApiResponse<IReadOnlyList<SessionDto>>.Ok(sessions));
    }

    /// <summary>Revokes one session. Revoking the current session also signs out.</summary>
    [HttpDelete("{id:guid}")]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status404NotFound)]
    public async Task<IActionResult> Revoke(Guid id, CancellationToken cancellationToken)
    {
        await Sender.Send(new RevokeSessionCommand(id), cancellationToken);
        return Ok(ApiResponse.Ok("Session revoked."));
    }

    /// <summary>Revokes every session except the current one.</summary>
    [HttpPost("revoke-others")]
    [ProducesResponseType<ApiResponse<RevokedSessionsResponse>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> RevokeOthers(CancellationToken cancellationToken)
    {
        var revoked = await Sender.Send(new RevokeOtherSessionsCommand(), cancellationToken);
        return Ok(ApiResponse<RevokedSessionsResponse>.Ok(new RevokedSessionsResponse(revoked), "Other sessions revoked."));
    }

    /// <param name="Revoked">Number of sessions revoked.</param>
    public sealed record RevokedSessionsResponse(int Revoked);
}
