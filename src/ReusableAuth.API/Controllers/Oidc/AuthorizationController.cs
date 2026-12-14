using System.Security.Claims;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.WebUtilities;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using ReusableAuth.API.Extensions;
using ReusableAuth.API.Filters;
using ReusableAuth.API.Models;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Application.Features.Authentication.Commands;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Infrastructure.OpenIddict;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.API.Controllers.Oidc;

/// <summary>
/// OpenID Connect protocol endpoints. OpenIddict validates every request (client, redirect URI, PKCE, scopes, tokens)
/// before these actions run; the actions only add the decisions OpenIddict leaves to the host: is the user signed in,
/// has consent been given, and what goes into the tokens.
/// </summary>
[AllowAnonymous]
[ApiExplorerSettings(IgnoreApi = true)]
[SecurityHeaders]
public sealed class AuthorizationController(OidcAuthorizationService oidc, ISender sender) : Controller
{
    public const string LoginPath = "/account/login";
    public const string SignedOutPath = "/account/signed-out";

    private static readonly HashSet<string> FormOnlyFields = new(StringComparer.Ordinal)
    {
        "submit.Accept", "submit.Deny", "submit.Logout", "__RequestVerificationToken",
    };

    [HttpGet("~/connect/authorize")]
    [HttpPost("~/connect/authorize")]
    [IgnoreAntiforgeryToken]
    public async Task<IActionResult> Authorize(CancellationToken cancellationToken)
    {
        var request = GetRequest();
        var signedIn = await AuthenticateSessionAsync();

        if (signedIn is null || request.HasPromptValue(PromptValues.Login) || MaxAgeExceeded(request, signedIn))
        {
            return request.HasPromptValue(PromptValues.None)
                ? ProtocolError(Errors.LoginRequired, "The user is not signed in.")
                : RedirectToLogin(request);
        }

        return Respond(await oidc.AuthorizeAsync(request, signedIn, consentGiven: false, cancellationToken));
    }

    [HttpPost("~/connect/authorize")]
    [FormValueRequired("submit.Accept")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Accept(CancellationToken cancellationToken)
    {
        var request = GetRequest();
        var signedIn = await AuthenticateSessionAsync();
        if (signedIn is null)
        {
            return RedirectToLogin(request);
        }

        return Respond(await oidc.AuthorizeAsync(request, signedIn, consentGiven: true, cancellationToken));
    }

    [HttpPost("~/connect/authorize")]
    [FormValueRequired("submit.Deny")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Deny(CancellationToken cancellationToken)
    {
        var signedIn = await AuthenticateSessionAsync();
        await oidc.RecordConsentDeniedAsync(GetRequest().ClientId, signedIn?.UserId, cancellationToken);
        return ProtocolError(Errors.AccessDenied, "The user denied the request.");
    }

    [HttpPost("~/connect/token")]
    [IgnoreAntiforgeryToken]
    [EnableRateLimiting(RateLimitPolicies.Token)]
    [Produces("application/json")]
    public async Task<IActionResult> Exchange(CancellationToken cancellationToken)
    {
        var request = GetRequest();

        ClaimsPrincipal? redeemed = null;
        if (request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType())
        {
            redeemed = (await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;
        }

        return Respond(await oidc.ExchangeAsync(request, redeemed, cancellationToken));
    }

    [HttpGet("~/connect/userinfo")]
    [HttpPost("~/connect/userinfo")]
    [IgnoreAntiforgeryToken]
    [Produces("application/json")]
    public async Task<IActionResult> UserInfo()
    {
        var principal = (await HttpContext.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;
        var claims = principal is null ? null : await oidc.GetUserInfoAsync(principal);

        return claims is null
            ? Challenge(ErrorProperties(Errors.InvalidToken, "The account is no longer available."),
                OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)
            : Ok(claims);
    }

    /// <summary>RP-initiated logout. Asks for confirmation, so a third-party page cannot sign the user out silently.</summary>
    [HttpGet("~/connect/logout")]
    [HttpPost("~/connect/logout")]
    [IgnoreAntiforgeryToken]
    public async Task<IActionResult> Logout()
    {
        GetRequest();
        return await AuthenticateSessionAsync() is null
            ? SignedOut()
            : View(new LogoutViewModel(RequestParameters()));
    }

    [HttpPost("~/connect/logout")]
    [FormValueRequired("submit.Logout")]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> LogoutConfirmed(CancellationToken cancellationToken)
    {
        GetRequest();
        await sender.Send(new LogoutCommand(), cancellationToken);
        return SignedOut();
    }

    private OpenIddictRequest GetRequest() =>
        HttpContext.GetOpenIddictServerRequest()
        ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

    private async Task<SignedInUser?> AuthenticateSessionAsync()
    {
        // The cookie handler re-checks the session row, so a logged-out or revoked session is not signed in here.
        var result = await HttpContext.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        if (!result.Succeeded
            || !Guid.TryParse(result.Principal.FindFirstValue(ClaimTypes.NameIdentifier), out var userId)
            || !Guid.TryParse(result.Principal.FindFirstValue(AuthClaimTypes.SessionId), out var sessionId))
        {
            return null;
        }

        return new SignedInUser(userId, sessionId, result.Properties?.IssuedUtc);
    }

    private static bool MaxAgeExceeded(OpenIddictRequest request, SignedInUser signedIn) =>
        request.MaxAge is { } maxAge
        && (signedIn.AuthenticatedAtUtc is not { } authenticatedAt
            || DateTimeOffset.UtcNow - authenticatedAt > TimeSpan.FromSeconds(maxAge));

    /// <summary>Sends the browser to the hosted login page, then back here without "prompt=login" to avoid a loop.</summary>
    private RedirectResult RedirectToLogin(OpenIddictRequest request)
    {
        var parameters = RequestParameters().Where(parameter => parameter.Key != Parameters.Prompt).ToList();
        var prompt = string.Join(' ', request.GetPromptValues().Remove(PromptValues.Login));
        if (prompt.Length > 0)
        {
            parameters.Add(new KeyValuePair<string, string>(Parameters.Prompt, prompt));
        }

        var returnUrl = Request.PathBase + Request.Path + QueryString.Create(parameters!);
        return Redirect(QueryHelpers.AddQueryString(Request.PathBase + LoginPath, "returnUrl", returnUrl));
    }

    /// <summary>The protocol parameters of this request, without consent buttons or the antiforgery token.</summary>
    private List<KeyValuePair<string, string>> RequestParameters()
    {
        IEnumerable<KeyValuePair<string, Microsoft.Extensions.Primitives.StringValues>> source =
            Request.HasFormContentType ? Request.Form : Request.Query;

        return source
            .Where(parameter => !FormOnlyFields.Contains(parameter.Key))
            .SelectMany(parameter => parameter.Value.Select(value => new KeyValuePair<string, string>(parameter.Key, value ?? string.Empty)))
            .ToList();
    }

    private IActionResult Respond(OidcOutcome outcome) => outcome switch
    {
        OidcOutcome.SignIn signIn => SignIn(signIn.Principal, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme),
        OidcOutcome.ConsentRequired consent => View("Consent",
            new ConsentViewModel(consent.ApplicationName, consent.Scopes, RequestParameters())),
        OidcOutcome.Rejected rejected => ProtocolError(rejected.Error, rejected.Description),
        _ => throw new InvalidOperationException($"Unexpected outcome {outcome.GetType().Name}."),
    };

    /// <summary>Returns the error to the client the way the protocol expects (redirect or JSON).</summary>
    private ForbidResult ProtocolError(string error, string description) =>
        Forbid(ErrorProperties(error, description), OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    private SignOutResult SignedOut() =>
        SignOut(new AuthenticationProperties { RedirectUri = Request.PathBase + SignedOutPath },
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

    private static AuthenticationProperties ErrorProperties(string error, string description) =>
        new(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description,
        });
}
