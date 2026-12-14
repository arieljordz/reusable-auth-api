using OpenIddict.Abstractions;
using OpenIddict.Server;
using ReusableAuth.Domain.Enums;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>
/// A disabled client cannot start a sign-in, exchange codes or refresh tokens, use client credentials, or introspect
/// tokens. (Its existing tokens are revoked when it is disabled.) Logout and token revocation stay open: they only
/// reduce access.
/// </summary>
internal sealed class RejectDisabledClients<TContext>(IOpenIddictApplicationManager applications)
    : IOpenIddictServerHandler<TContext>
    where TContext : OpenIddictServerEvents.BaseValidatingContext
{
    public const string DisabledDescription = "This client application is disabled.";

    public static OpenIddictServerHandlerDescriptor Descriptor { get; } =
        OpenIddictServerHandlerDescriptor.CreateBuilder<TContext>()
            .UseScopedHandler<RejectDisabledClients<TContext>>()
            // After OpenIddict's own checks, so unknown or unauthenticated clients get its standard errors.
            .SetOrder(int.MaxValue - 100_000)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(TContext context)
    {
        var clientId = context switch
        {
            OpenIddictServerEvents.ValidateAuthorizationRequestContext authorization => authorization.ClientId,
            OpenIddictServerEvents.BaseValidatingClientContext client => client.ClientId,
            _ => null,
        };

        if (context.IsRejected || string.IsNullOrEmpty(clientId))
        {
            return;
        }

        var application = await applications.FindByClientIdAsync(clientId, context.CancellationToken);
        if (application is null)
        {
            return;
        }

        var properties = await applications.GetPropertiesAsync(application, context.CancellationToken);
        if (ClientProperties.GetStatus(properties) == ClientStatus.Disabled)
        {
            // The authorization endpoint has no "invalid_client" error (RFC 6749, 4.1.2.1).
            var error = context is OpenIddictServerEvents.ValidateAuthorizationRequestContext
                ? Errors.UnauthorizedClient
                : Errors.InvalidClient;
            context.Reject(error: error, description: DisabledDescription);
        }
    }
}
