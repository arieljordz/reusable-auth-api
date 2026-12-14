using System.Collections.Immutable;
using System.Security.Claims;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using ReusableAuth.Application.Common.Interfaces;
using ReusableAuth.Domain.Constants;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.Identity;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>The identity provider's own signed-in user, from the session cookie.</summary>
public sealed record SignedInUser(Guid UserId, Guid SessionId, DateTimeOffset? AuthenticatedAtUtc);

public sealed record ConsentScope(string Name, string Description);

/// <summary>Result of an OpenID Connect decision; the API turns it into the matching protocol response.</summary>
public abstract record OidcOutcome
{
    public sealed record SignIn(ClaimsPrincipal Principal) : OidcOutcome;

    public sealed record ConsentRequired(string ApplicationName, IReadOnlyList<ConsentScope> Scopes) : OidcOutcome;

    public sealed record Rejected(string Error, string Description) : OidcOutcome;
}

/// <summary>
/// Decisions behind the authorization, token and userinfo endpoints: account checks, consent, and which claims go into
/// which token. Protocol validation itself (client, redirect URI, PKCE, scopes, token signatures, lifetimes, reuse) is
/// done by OpenIddict before these methods run.
/// </summary>
public sealed class OidcAuthorizationService(
    UserManager<ApplicationUser> userManager,
    IOpenIddictApplicationManager applicationManager,
    IOpenIddictAuthorizationManager authorizationManager,
    IOpenIddictScopeManager scopeManager,
    ISessionRepository sessions,
    IPermissionService permissionService,
    IAuditLog auditLog,
    TimeProvider timeProvider)
{
    private const string AccountUnavailable = "The account is not allowed to sign in.";

    /// <summary>Authorization endpoint. <paramref name="consentGiven"/> is true when the user just accepted the consent page.</summary>
    public async Task<OidcOutcome> AuthorizeAsync(
        OpenIddictRequest request,
        SignedInUser signedIn,
        bool consentGiven,
        CancellationToken cancellationToken)
    {
        var user = await userManager.FindByIdAsync(signedIn.UserId.ToString());
        if (user is null || !CanUseAccount(user))
        {
            await auditLog.RecordAsync(ClientSignIn(signedIn.UserId, request.ClientId, "account_unavailable"), cancellationToken);
            return new OidcOutcome.Rejected(Errors.AccessDenied, AccountUnavailable);
        }

        var application = await applicationManager.FindByClientIdAsync(request.ClientId!, cancellationToken)
            ?? throw new InvalidOperationException("The client application was validated but cannot be found.");
        var applicationId = await applicationManager.GetIdAsync(application, cancellationToken)
            ?? throw new InvalidOperationException("The client application has no identifier.");
        var consentType = await applicationManager.GetConsentTypeAsync(application, cancellationToken);

        var subject = user.Id.ToString();
        var scopes = request.GetScopes();

        // Permanent authorizations record consent the user already gave for these scopes.
        var hasConsent = false;
        await foreach (var _ in authorizationManager.FindAsync(
                           subject, applicationId, Statuses.Valid, AuthorizationTypes.Permanent, scopes, cancellationToken))
        {
            hasConsent = true;
            break;
        }

        if (consentType == ConsentTypes.External && !hasConsent)
        {
            await auditLog.RecordAsync(ClientSignIn(user.Id, request.ClientId, "not_authorized_for_client"), cancellationToken);
            return new OidcOutcome.Rejected(Errors.ConsentRequired, "This account is not allowed to use this application.");
        }

        var consentScreenNeeded = consentType is ConsentTypes.Explicit or ConsentTypes.Systematic
                                  && (!hasConsent || request.HasPromptValue(PromptValues.Consent));

        if (consentScreenNeeded && !consentGiven)
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return new OidcOutcome.Rejected(Errors.ConsentRequired, "Interactive user consent is required.");
            }

            var name = await applicationManager.GetLocalizedDisplayNameAsync(application, cancellationToken) ?? request.ClientId!;
            return new OidcOutcome.ConsentRequired(name, await DescribeScopesAsync(scopes, cancellationToken));
        }

        var identity = await CreateUserIdentityAsync(user, signedIn, request.ClientId!, scopes, cancellationToken);

        if (consentScreenNeeded && !hasConsent)
        {
            // Remember the consent. Tokens are not attached to this authorization: OpenIddict gives each sign-in its own
            // ad-hoc authorization, so refresh token reuse revokes that sign-in's tokens only, not the consent.
            await authorizationManager.CreateAsync(
                identity, subject, applicationId, AuthorizationTypes.Permanent, scopes, cancellationToken);
            await auditLog.RecordAsync(
                new AuditEntry(AuditEvents.ConsentGranted)
                {
                    UserId = user.Id,
                    ClientId = request.ClientId,
                    Details = new Dictionary<string, string?> { ["scopes"] = string.Join(' ', scopes) },
                },
                cancellationToken);
        }

        await auditLog.RecordAsync(
            ClientSignIn(user.Id, request.ClientId, failure: null) with
            {
                TargetType = AuditTargets.Session,
                TargetId = signedIn.SessionId.ToString(),
                Details = new Dictionary<string, string?> { ["scopes"] = string.Join(' ', scopes) },
            },
            cancellationToken);

        return new OidcOutcome.SignIn(new ClaimsPrincipal(identity));
    }

    /// <summary>The user declined the consent page.</summary>
    public Task RecordConsentDeniedAsync(string? clientId, Guid? userId, CancellationToken cancellationToken) =>
        auditLog.RecordAsync(new AuditEntry(AuditEvents.ConsentDenied, Succeeded: false) { UserId = userId, ClientId = clientId }, cancellationToken);

    private static AuditEntry ClientSignIn(Guid userId, string? clientId, string? failure) =>
        new(AuditEvents.ClientSignIn, Succeeded: failure is null)
        {
            UserId = userId,
            ClientId = clientId,
            Details = failure is null ? null : new Dictionary<string, string?> { ["reason"] = failure },
        };

    /// <summary>
    /// Token endpoint. For codes and refresh tokens, <paramref name="redeemed"/> is the principal OpenIddict extracted
    /// and validated; claims are refreshed from the current account so role or profile changes apply on refresh.
    /// </summary>
    public async Task<OidcOutcome> ExchangeAsync(
        OpenIddictRequest request,
        ClaimsPrincipal? redeemed,
        CancellationToken cancellationToken)
    {
        if (request.IsClientCredentialsGrantType())
        {
            return await CreateClientPrincipalAsync(request, cancellationToken);
        }

        if (!(request.IsAuthorizationCodeGrantType() || request.IsRefreshTokenGrantType()) || redeemed is null)
        {
            return new OidcOutcome.Rejected(Errors.UnsupportedGrantType, "The grant type is not supported.");
        }

        var user = await userManager.FindByIdAsync(redeemed.GetClaim(Claims.Subject) ?? string.Empty);
        if (user is null || !CanUseAccount(user))
        {
            return new OidcOutcome.Rejected(Errors.InvalidGrant, "The token is no longer valid.");
        }

        if (request.IsRefreshTokenGrantType() && Guid.TryParse(redeemed.GetClaim(AuthClaimTypes.SessionId), out var sessionId))
        {
            var session = await sessions.GetAsync(sessionId, cancellationToken);
            if (session is not null && session.Touch(timeProvider.GetUtcNow()))
            {
                await sessions.SaveChangesAsync(cancellationToken);
            }
        }

        // Keep OpenIddict's own claims (scopes, resources, authorization id, sid, auth_time) and refresh the user's.
        var identity = new ClaimsIdentity(
            redeemed.Claims, TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        await ApplyUserClaimsAsync(identity, user, request.ClientId!, cancellationToken);
        identity.SetDestinations(OidcClaims.GetDestinations);

        return new OidcOutcome.SignIn(new ClaimsPrincipal(identity));
    }

    /// <summary>Userinfo endpoint: current values of the claims the access token's scopes allow. Null if the user is gone.</summary>
    public async Task<Dictionary<string, object>?> GetUserInfoAsync(ClaimsPrincipal principal)
    {
        var user = await userManager.FindByIdAsync(principal.GetClaim(Claims.Subject) ?? string.Empty);
        if (user is null || !CanUseAccount(user))
        {
            return null;
        }

        var claims = new Dictionary<string, object>(StringComparer.Ordinal) { [Claims.Subject] = user.Id.ToString() };

        if (principal.HasScope(Scopes.Profile))
        {
            claims[Claims.Name] = DisplayName(user);
            AddIfPresent(claims, Claims.GivenName, user.FirstName);
            AddIfPresent(claims, Claims.FamilyName, user.LastName);
        }

        if (principal.HasScope(Scopes.Email))
        {
            claims[Claims.Email] = user.Email!;
            claims[Claims.EmailVerified] = user.EmailConfirmed;
        }

        if (principal.HasScope(Scopes.Roles))
        {
            claims[Claims.Role] = await userManager.GetRolesAsync(user);
        }

        return claims;
    }

    private async Task<ClaimsIdentity> CreateUserIdentityAsync(
        ApplicationUser user,
        SignedInUser signedIn,
        string clientId,
        ImmutableArray<string> scopes,
        CancellationToken cancellationToken)
    {
        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);

        identity.SetScopes(scopes);
        identity.SetResources(await ListResourcesAsync(scopes, cancellationToken));
        identity.SetClaim(AuthClaimTypes.SessionId, signedIn.SessionId.ToString("D"));
        if (signedIn.AuthenticatedAtUtc is { } authenticatedAt)
        {
            identity.SetClaim(Claims.AuthenticationTime, authenticatedAt.ToUnixTimeSeconds());
        }

        await ApplyUserClaimsAsync(identity, user, clientId, cancellationToken);
        identity.SetDestinations(OidcClaims.GetDestinations);
        return identity;
    }

    private async Task<OidcOutcome> CreateClientPrincipalAsync(OpenIddictRequest request, CancellationToken cancellationToken)
    {
        var application = await applicationManager.FindByClientIdAsync(request.ClientId!, cancellationToken)
            ?? throw new InvalidOperationException("The client application was validated but cannot be found.");

        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        identity.SetClaim(Claims.Subject, request.ClientId);
        identity.SetClaim(Claims.Name, await applicationManager.GetDisplayNameAsync(application, cancellationToken));
        identity.SetScopes(request.GetScopes());
        identity.SetResources(await ListResourcesAsync(identity.GetScopes(), cancellationToken));
        identity.SetDestinations(static _ => [Destinations.AccessToken]);

        await auditLog.RecordAsync(
            new AuditEntry(AuditEvents.ClientCredentialsIssued)
            {
                ClientId = request.ClientId,
                Details = new Dictionary<string, string?> { ["scopes"] = string.Join(' ', identity.GetScopes()) },
            },
            cancellationToken);

        return new OidcOutcome.SignIn(new ClaimsPrincipal(identity));
    }

    /// <summary>
    /// Sets the user's current claims, replacing older values; empty values remove the claim. With the "permissions"
    /// scope, adds the user's permissions of this client application (never another client's, nor platform ones).
    /// </summary>
    private async Task ApplyUserClaimsAsync(
        ClaimsIdentity identity,
        ApplicationUser user,
        string clientId,
        CancellationToken cancellationToken)
    {
        identity.SetClaims(
            AuthClaimTypes.Permission,
            identity.HasScope(OidcConstants.PermissionsScope)
                ? [.. await permissionService.GetClientPermissionsAsync(user.Id, clientId, cancellationToken)]
                : []);

        identity.SetClaim(Claims.Subject, user.Id.ToString())
            .SetClaim(Claims.Email, user.Email)
            .SetClaim(Claims.EmailVerified, user.EmailConfirmed)
            .SetClaim(Claims.Name, DisplayName(user))
            .SetClaim(Claims.GivenName, user.FirstName)
            .SetClaim(Claims.FamilyName, user.LastName)
            .SetClaims(Claims.Role, [.. await userManager.GetRolesAsync(user)]);
    }

    private async Task<List<string>> ListResourcesAsync(ImmutableArray<string> scopes, CancellationToken cancellationToken)
    {
        var resources = new List<string>();
        await foreach (var resource in scopeManager.ListResourcesAsync(scopes, cancellationToken))
        {
            resources.Add(resource);
        }

        return resources;
    }

    private async Task<IReadOnlyList<ConsentScope>> DescribeScopesAsync(ImmutableArray<string> scopes, CancellationToken cancellationToken)
    {
        var described = new List<ConsentScope>();
        foreach (var scope in scopes)
        {
            var description = scope switch
            {
                Scopes.OpenId => "Sign you in with your ReusableAuth account",
                Scopes.Profile => "See your name",
                Scopes.Email => "See your email address",
                Scopes.Roles => "See your roles",
                OidcConstants.PermissionsScope => "See what you are allowed to do in this application",
                Scopes.OfflineAccess => "Keep you signed in while you are away",
                _ => await scopeManager.FindByNameAsync(scope, cancellationToken) is { } entity
                    ? await scopeManager.GetLocalizedDisplayNameAsync(entity, cancellationToken) ?? scope
                    : scope,
            };

            described.Add(new ConsentScope(scope, description));
        }

        return described;
    }

    private static bool CanUseAccount(ApplicationUser user) => user.Status == AccountStatus.Active && user.EmailConfirmed;

    private static string DisplayName(ApplicationUser user)
    {
        var name = string.Join(' ', new[] { user.FirstName, user.LastName }.Where(part => !string.IsNullOrWhiteSpace(part)));
        return name.Length > 0 ? name : user.Email!;
    }

    private static void AddIfPresent(Dictionary<string, object> claims, string type, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            claims[type] = value;
        }
    }
}
