using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using ReusableAuth.API.Extensions;
using ReusableAuth.API.Filters;
using ReusableAuth.API.Models;
using ReusableAuth.Application.Common.Exceptions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Features.Authentication.Commands;

namespace ReusableAuth.API.Controllers.Oidc;

/// <summary>
/// The hosted login page that /connect/authorize sends users to. It signs in through the same
/// <see cref="LoginCommand"/> as the JSON login endpoint (lockout, verification, sessions), then returns to the
/// authorization request.
/// </summary>
[AllowAnonymous]
[ApiExplorerSettings(IgnoreApi = true)]
[SecurityHeaders]
[Route("account")]
public sealed class AccountController(ISender sender) : Controller
{
    [HttpGet("login")]
    public IActionResult Login(string? returnUrl) => View(new LoginViewModel { ReturnUrl = LocalOnly(returnUrl) });

    [HttpPost("login")]
    [ValidateAntiForgeryToken]
    [EnableRateLimiting(RateLimitPolicies.Authentication)]
    public async Task<IActionResult> Login(LoginViewModel model, CancellationToken cancellationToken)
    {
        model.ReturnUrl = LocalOnly(model.ReturnUrl);

        try
        {
            await sender.Send(
                new LoginCommand(model.Email ?? string.Empty, model.Password ?? string.Empty, model.RememberMe),
                cancellationToken);
        }
        catch (Exception exception) when (exception is ValidationException or UnauthorizedException or ForbiddenAccessException)
        {
            model.Error = exception is ValidationException ? "Enter a valid email address and your password." : exception.Message;
            model.Password = null;
            Response.StatusCode = exception is ForbiddenAccessException
                ? StatusCodes.Status403Forbidden
                : StatusCodes.Status400BadRequest;
            return View(model);
        }

        // Only local URLs: the login page must not become an open redirect.
        return model.ReturnUrl is null ? RedirectToAction(nameof(SignedIn)) : LocalRedirect(model.ReturnUrl);
    }

    [HttpGet("signed-in")]
    public IActionResult SignedIn() => View();

    [HttpGet("signed-out")]
    public IActionResult SignedOut() => View();

    private string? LocalOnly(string? returnUrl) =>
        !string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl) ? returnUrl : null;
}
