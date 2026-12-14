namespace ReusableAuth.Infrastructure.OpenIddict;

/// <summary>Names shared by the OpenID Connect server, its clients and the management API.</summary>
public static class OidcConstants
{
    /// <summary>Scope a client requests to call the ReusableAuth management API.</summary>
    public const string ApiScope = "reusableauth.api";

    /// <summary>Audience ("aud") of access tokens for the management API; the API only accepts tokens carrying it.</summary>
    public const string ApiAudience = "reusableauth-api";

    /// <summary>Scope a client requests to receive the user's permissions for that client in the access token.</summary>
    public const string PermissionsScope = "permissions";

    public static class Endpoints
    {
        public const string Authorize = "connect/authorize";
        public const string Token = "connect/token";
        public const string UserInfo = "connect/userinfo";
        public const string EndSession = "connect/logout";
        public const string Revocation = "connect/revoke";
        public const string Introspection = "connect/introspect";
    }
}
