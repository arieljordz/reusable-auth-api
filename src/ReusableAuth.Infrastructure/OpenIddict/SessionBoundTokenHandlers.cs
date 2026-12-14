using System.Security.Claims;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Validation;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>
/// Tokens issued to a signed-in user carry the session id ("sid"). Once that session is logged out, revoked or expired,
/// its authorization codes, refresh tokens and access tokens are refused, here and at the introspection and userinfo
/// endpoints. Client credentials tokens carry no session and are unaffected.
/// </summary>
internal static class SessionBoundTokens
{
    public const string SessionEndedDescription = "The session this token belongs to has ended.";

    public static async ValueTask<bool> IsSessionActiveAsync(
        ClaimsPrincipal principal,
        ISessionRepository sessions,
        TimeProvider timeProvider,
        CancellationToken cancellationToken)
    {
        var sessionClaim = principal.GetClaim(AuthClaimTypes.SessionId);
        if (string.IsNullOrEmpty(sessionClaim))
        {
            return true;
        }

        return Guid.TryParse(sessionClaim, out var sessionId)
               && Guid.TryParse(principal.GetClaim(Claims.Subject), out var userId)
               && await sessions.IsActiveAsync(sessionId, userId, timeProvider.GetUtcNow(), cancellationToken);
    }
}

/// <summary>Server side: authorization codes and refresh tokens at /connect/token, tokens at introspection and userinfo.</summary>
internal sealed class RejectEndedSessionServerTokens(ISessionRepository sessions, TimeProvider timeProvider)
    : IOpenIddictServerHandler<OpenIddictServerEvents.ValidateTokenContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<OpenIddictServerEvents.ValidateTokenContext>()
            .UseScopedHandler<RejectEndedSessionServerTokens>()
            .SetOrder(OpenIddictServerHandlers.Protection.ValidateAuthorizationEntry.Descriptor.Order + 1_000)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(OpenIddictServerEvents.ValidateTokenContext context)
    {
        // Identity tokens stay usable as id_token_hint so a client can still finish logout after the session ended.
        if (context.IsRejected || context.Principal is not { } principal
            || principal.HasTokenType(TokenTypeIdentifiers.IdentityToken))
        {
            return;
        }

        if (!await SessionBoundTokens.IsSessionActiveAsync(principal, sessions, timeProvider, context.CancellationToken))
        {
            var isGrant = principal.HasTokenType(TokenTypeIdentifiers.Private.AuthorizationCode)
                          || principal.HasTokenType(TokenTypeIdentifiers.RefreshToken);

            context.Reject(
                error: isGrant ? Errors.InvalidGrant : Errors.InvalidToken,
                description: SessionBoundTokens.SessionEndedDescription);
        }
    }
}

/// <summary>Validation side: bearer access tokens presented to the management API.</summary>
internal sealed class RejectEndedSessionAccessTokens(ISessionRepository sessions, TimeProvider timeProvider)
    : IOpenIddictValidationHandler<OpenIddictValidationEvents.ValidateTokenContext>
{
    public static OpenIddictValidationHandlerDescriptor Descriptor { get; } =
        OpenIddictValidationHandlerDescriptor.CreateBuilder<OpenIddictValidationEvents.ValidateTokenContext>()
            .UseScopedHandler<RejectEndedSessionAccessTokens>()
            .SetOrder(OpenIddictValidationHandlers.Protection.ValidateAuthorizationEntry.Descriptor.Order + 1_000)
            .SetType(OpenIddictValidationHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(OpenIddictValidationEvents.ValidateTokenContext context)
    {
        if (context.IsRejected || context.Principal is not { } principal)
        {
            return;
        }

        if (!await SessionBoundTokens.IsSessionActiveAsync(principal, sessions, timeProvider, context.CancellationToken))
        {
            context.Reject(error: Errors.InvalidToken, description: SessionBoundTokens.SessionEndedDescription);
        }
    }
}
