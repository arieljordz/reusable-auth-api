using Microsoft.AspNetCore.Mvc;
using ReusableAuth.Application.Common.Interfaces;

namespace ReusableAuth.API.Controllers;

/// <summary>
/// Base for management API controllers: versioned route, JSON in and out, and access to the request dispatcher.
/// Controllers stay thin and send a command or query; business rules live in Application.
/// </summary>
[ApiController]
[Route("api/v1/[controller]")]
[Produces("application/json")]
public abstract class ApiControllerBase : ControllerBase
{
    private ISender? _sender;

    protected ISender Sender => _sender ??= HttpContext.RequestServices.GetRequiredService<ISender>();
}
