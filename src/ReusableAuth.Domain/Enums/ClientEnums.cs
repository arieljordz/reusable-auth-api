namespace ReusableAuth.Domain.Enums;

public enum ClientType
{
    /// <summary>Browser and mobile apps: cannot keep a secret, so they authenticate with PKCE only.</summary>
    Public = 0,

    /// <summary>Server-side apps and services that can keep a client secret.</summary>
    Confidential = 1,
}

public enum ClientConsentType
{
    /// <summary>The user is asked once per client and scope set; the answer is remembered.</summary>
    Explicit = 0,

    /// <summary>No consent screen. Only for first-party applications.</summary>
    Implicit = 1,

    /// <summary>Only users an administrator has already authorized may sign in to the client.</summary>
    External = 2,
}

public enum ClientGrantType
{
    AuthorizationCode = 0,
    RefreshToken = 1,
    ClientCredentials = 2,
}

public enum ClientStatus
{
    Active = 0,

    /// <summary>The client cannot sign users in or obtain tokens, and its existing tokens are revoked.</summary>
    Disabled = 1,
}

/// <summary>Who owns a client registration.</summary>
public enum ClientManagedBy
{
    /// <summary>Created through the client management API, which can change it.</summary>
    Api = 0,

    /// <summary>Declared under "OpenIddict:Clients" and re-applied at every startup; read-only through the API.</summary>
    Configuration = 1,
}
