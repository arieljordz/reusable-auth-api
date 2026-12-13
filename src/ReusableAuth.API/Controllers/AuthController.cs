using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using ReusableAuth.API.Extensions;
using ReusableAuth.Application.Common.Models;
using ReusableAuth.Application.Features.Authentication;
using ReusableAuth.Application.Features.Authentication.Commands;
using ReusableAuth.Application.Features.Authentication.DTOs;

namespace ReusableAuth.API.Controllers;

/// <summary>
/// Account endpoints of the identity provider. Signing in here creates a cookie session at the identity provider;
/// client applications obtain tokens through the OpenID Connect endpoints, never from these endpoints.
/// </summary>
public sealed class AuthController : ApiControllerBase
{
    /// <summary>Registers a new account and sends a verification email.</summary>
    /// <remarks>Returns 202 whether or not the email is already registered, so the endpoint cannot reveal accounts.</remarks>
    [HttpPost("register")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.Authentication)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status202Accepted)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> Register(RegisterCommand command, CancellationToken cancellationToken)
    {
        await Sender.Send(command, cancellationToken);
        return Accepted(ApiResponse.Ok(AuthMessages.RegistrationAccepted));
    }

    /// <summary>Signs in with email and password and sets the HttpOnly session cookie.</summary>
    /// <remarks>
    /// 401 covers unknown email, wrong password and temporary lockout alike. 403 is returned only after the password
    /// was verified, for an unverified email or a disabled account.
    /// </remarks>
    [HttpPost("login")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.Authentication)]
    [ProducesResponseType<ApiResponse<LoginResponse>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status403Forbidden)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> Login(LoginCommand command, CancellationToken cancellationToken)
    {
        var result = await Sender.Send(command, cancellationToken);
        return Ok(ApiResponse<LoginResponse>.Ok(result, AuthMessages.LoggedIn));
    }

    /// <summary>Ends the current session and clears the session cookie.</summary>
    [HttpPost("logout")]
    [Authorize]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> Logout(CancellationToken cancellationToken)
    {
        await Sender.Send(new LogoutCommand(), cancellationToken);
        return Ok(ApiResponse.Ok("Signed out."));
    }

    /// <summary>Verifies an email address with the token from the verification email. Each token works once.</summary>
    [HttpPost("verify-email")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.Authentication)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> VerifyEmail(VerifyEmailCommand command, CancellationToken cancellationToken)
    {
        await Sender.Send(command, cancellationToken);
        return Ok(ApiResponse.Ok(AuthMessages.EmailVerified));
    }

    /// <summary>Sends a new verification email to an unverified account. Limited per IP and per account.</summary>
    [HttpPost("resend-verification")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.AccountEmail)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status202Accepted)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> ResendVerification(ResendVerificationCommand command, CancellationToken cancellationToken)
    {
        await Sender.Send(command, cancellationToken);
        return Accepted(ApiResponse.Ok(AuthMessages.VerificationEmailRequested));
    }

    /// <summary>Sends a password reset email to a verified account. Same response whether or not the account exists.</summary>
    [HttpPost("forgot-password")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.AccountEmail)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status202Accepted)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> ForgotPassword(ForgotPasswordCommand command, CancellationToken cancellationToken)
    {
        await Sender.Send(command, cancellationToken);
        return Accepted(ApiResponse.Ok(AuthMessages.PasswordResetRequested));
    }

    /// <summary>Sets a new password with a single-use reset token and signs out every session of the account.</summary>
    [HttpPost("reset-password")]
    [AllowAnonymous]
    [EnableRateLimiting(RateLimitPolicies.Authentication)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> ResetPassword(ResetPasswordCommand command, CancellationToken cancellationToken)
    {
        await Sender.Send(command, cancellationToken);
        return Ok(ApiResponse.Ok(AuthMessages.PasswordReset));
    }

    /// <summary>Changes the signed-in user's password and signs out their other sessions.</summary>
    [HttpPost("change-password")]
    [Authorize]
    [EnableRateLimiting(RateLimitPolicies.Authentication)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status200OK)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status400BadRequest)]
    [ProducesResponseType<ApiResponse<object>>(StatusCodes.Status401Unauthorized)]
    public async Task<IActionResult> ChangePassword(ChangePasswordCommand command, CancellationToken cancellationToken)
    {
        await Sender.Send(command, cancellationToken);
        return Ok(ApiResponse.Ok(AuthMessages.PasswordChanged));
    }
}
