using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>
/// Audits refresh token and authorization code reuse. Runs just before OpenIddict's own token entry check and repeats
/// its test (already redeemed, outside the reuse leeway) without changing anything: OpenIddict still rejects the request
/// and revokes the token chain. This handler only records that it happened, for alerting.
/// </summary>
internal sealed class TokenReuseAuditHandler(
    IOpenIddictTokenManager tokenManager,
    IOptionsMonitor<OpenIddictServerOptions> serverOptions,
    IAuditLog auditLog,
    TimeProvider timeProvider) : IOpenIddictServerHandler<OpenIddictServerEvents.ValidateTokenContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<OpenIddictServerEvents.ValidateTokenContext>()
            .UseScopedHandler<TokenReuseAuditHandler>()
            .SetOrder(OpenIddictServerHandlers.Protection.ValidateTokenEntry.Descriptor.Order - 1)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(OpenIddictServerEvents.ValidateTokenContext context)
    {
        if (context.IsRejected || context.Principal is not { } principal)
        {
            return;
        }

        var isRefreshToken = principal.HasTokenType(TokenTypeIdentifiers.RefreshToken);
        var isCode = principal.HasTokenType(TokenTypeIdentifiers.Private.AuthorizationCode);
        if ((!isRefreshToken && !isCode) || principal.GetTokenId() is not { Length: > 0 } tokenId)
        {
            return;
        }

        var token = await tokenManager.FindByIdAsync(tokenId, context.CancellationToken);
        if (token is null || !await tokenManager.HasStatusAsync(token, Statuses.Redeemed, context.CancellationToken))
        {
            return;
        }

        // A refresh token used again within the configured leeway is a legitimate concurrent refresh, not reuse.
        if (isRefreshToken && serverOptions.CurrentValue.RefreshTokenReuseLeeway is { } leeway
            && await tokenManager.GetRedemptionDateAsync(token, context.CancellationToken) is { } redeemedAt
            && redeemedAt + leeway >= timeProvider.GetUtcNow())
        {
            return;
        }

        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.TokenReuse, Succeeded: false)
            {
                UserId = Guid.TryParse(principal.GetClaim(Claims.Subject), out var userId) ? userId : null,
                ClientId = context.Request?.ClientId ?? principal.GetPresenters().FirstOrDefault(),
                TargetType = AuditTargets.Session,
                TargetId = principal.GetClaim(AuthClaimTypes.SessionId),
                Details = new Dictionary<string, string?>
                {
                    ["tokenType"] = isRefreshToken ? "refresh_token" : "authorization_code",
                    ["tokenId"] = tokenId,
                },
            },
            context.CancellationToken);
    }
}
