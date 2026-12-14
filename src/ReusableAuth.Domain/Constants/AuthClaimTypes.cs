namespace ReusableAuth.Domain.Constants;

/// <summary>Claim types issued by the platform, aligned with OpenID Connect names.</summary>
public static class AuthClaimTypes
{
    /// <summary>Id of the <see cref="Entities.UserSession"/> the principal belongs to (OIDC "sid").</summary>
    public const string SessionId = "sid";

    /// <summary>
    /// One application permission of the user for the client the token was issued to (only with the "permissions" scope).
    /// </summary>
    public const string Permission = "permission";
}
