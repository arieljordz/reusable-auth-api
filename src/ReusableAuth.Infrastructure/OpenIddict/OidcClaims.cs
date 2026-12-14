using System.Security.Claims;
using OpenIddict.Abstractions;
using ReusableAuth.Domain.Constants;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>Which token each user claim goes into. Personal data and roles only travel when their scope was granted.</summary>
public static class OidcClaims
{
    public static IEnumerable<string> GetDestinations(Claim claim)
    {
        var identity = claim.Subject;

        switch (claim.Type)
        {
            case Claims.Subject or AuthClaimTypes.SessionId:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                break;

            case Claims.AuthenticationTime:
                yield return Destinations.IdentityToken;
                break;

            case Claims.Name or Claims.GivenName or Claims.FamilyName when identity?.HasScope(Scopes.Profile) == true:
            case Claims.Email or Claims.EmailVerified when identity?.HasScope(Scopes.Email) == true:
            // Roles are platform-wide; a client only sees them when it was allowed the "roles" scope.
            case Claims.Role when identity?.HasScope(Scopes.Roles) == true:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                break;

            // Application permissions are for the client's API, so only the access token carries them.
            case AuthClaimTypes.Permission when identity?.HasScope(OidcConstants.PermissionsScope) == true:
                yield return Destinations.AccessToken;
                break;

            // Everything else (including any security stamp) stays out of tokens.
            default:
                yield break;
        }
    }
}
