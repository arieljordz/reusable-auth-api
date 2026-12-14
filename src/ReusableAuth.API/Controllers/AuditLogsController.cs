using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.AuditLogs;
using ReusableAuth.Domain.Constants;

namespace ReusableAuth.API.Controllers;

/// <summary>
/// The audit trail of security events: sign-ins, account changes, token reuse, denied access and every administrative
/// change. Read-only; entries are removed only by the retention period (Maintenance:AuditLogRetention).
/// </summary>
[Authorize]
[Route("api/v1/audit-logs")]
public sealed class AuditLogsController : ApiControllerBase
{
    /// <summary>
    /// Lists audit events, newest first. Filter by <c>userId</c> (the account concerned), <c>actorId</c> (who acted),
    /// <c>eventType</c> (for example <c>auth.login_failed</c>), <c>clientId</c>, <c>succeeded</c>, and a time range
    /// <c>from</c> (inclusive) to <c>to</c> (exclusive).
    /// </summary>
    [HttpGet]
    [Authorize(Policy = PlatformPermissions.AuditLogsView)]
    [ProducesResponseType<ApiResponse<PagedResult<AuditLogDto>>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> List([FromQuery] ListAuditLogsQuery query, CancellationToken cancellationToken) =>
        Ok(ApiResponse<PagedResult<AuditLogDto>>.Ok(await Sender.Send(query, cancellationToken)));
}
