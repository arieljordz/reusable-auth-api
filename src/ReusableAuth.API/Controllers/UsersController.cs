using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Users.Queries;

namespace ReusableAuth.API.Controllers;

[Authorize]
public sealed class UsersController : ApiControllerBase
{
    /// <summary>Profile of the signed-in user.</summary>
    [HttpGet("me")]
    [ProducesResponseType<ApiResponse<CurrentUserDto>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> GetMe(CancellationToken cancellationToken)
    {
        var user = await Sender.Send(new GetCurrentUserQuery(), cancellationToken);
        return Ok(ApiResponse<CurrentUserDto>.Ok(user));
    }
}
