namespace ReusableAuth.IntegrationTests.Infrastructure;

/// <summary>OpenID Connect clients registered for the integration tests (through configuration, like real deployments).</summary>
public static class TestClients
{
    public const string SpaOrigin = "https://spa.example.test";

    /// <summary>Public, first-party (no consent screen), refresh tokens.</summary>
    public const string Spa = "test-spa";
    public const string SpaRedirectUri = SpaOrigin + "/callback";
    public const string SpaPostLogoutRedirectUri = SpaOrigin + "/";

    /// <summary>Public, asks the user for consent.</summary>
    public const string Consent = "test-consent";
    public const string ConsentRedirectUri = "https://consent.example.test/callback";

    /// <summary>Public, only for users an administrator pre-authorized.</summary>
    public const string External = "test-external";
    public const string ExternalRedirectUri = "https://external.example.test/callback";

    /// <summary>Confidential, client credentials only.</summary>
    public const string Service = "test-service";
    public const string ServiceSecret = "integration-test-secret-0123456789abcdef";

    /// <summary>A configured scope for another API (a resource server), and the audience of its tokens.</summary>
    public const string OrdersApiScope = "orders.api";
    public const string OrdersApiAudience = "orders-api";

    public const string SpaScopes = "openid profile email roles offline_access reusableauth.api";

    /// <summary>What <see cref="Spa"/> may request: <see cref="SpaScopes"/> plus its application permissions.</summary>
    public const string SpaAllowedScopes = SpaScopes + " permissions";

    public static IEnumerable<KeyValuePair<string, string?>> Configuration()
    {
        foreach (var setting in Client(Spa, "Test SPA", "Public", "Implicit",
                     ["AuthorizationCode", "RefreshToken"], [SpaRedirectUri], [SpaPostLogoutRedirectUri],
                     SpaAllowedScopes.Split(' ')))
        {
            yield return setting;
        }

        foreach (var setting in Client(Consent, "Consent Test App", "Public", "Explicit",
                     ["AuthorizationCode"], [ConsentRedirectUri], [], ["openid", "profile", "email"]))
        {
            yield return setting;
        }

        foreach (var setting in Client(External, "External Test App", "Public", "External",
                     ["AuthorizationCode"], [ExternalRedirectUri], [], ["openid"]))
        {
            yield return setting;
        }

        foreach (var setting in Client(Service, "Test Service", "Confidential", "Implicit",
                     ["ClientCredentials"], [], [], ["reusableauth.api", OrdersApiScope]))
        {
            yield return setting;
        }

        yield return new($"OpenIddict:Clients:{Service}:ClientSecret", ServiceSecret);
        yield return new($"OpenIddict:ApiScopes:{OrdersApiScope}:DisplayName", "Manage your orders");
        yield return new($"OpenIddict:ApiScopes:{OrdersApiScope}:Audience", OrdersApiAudience);
    }

    private static IEnumerable<KeyValuePair<string, string?>> Client(
        string clientId,
        string displayName,
        string clientType,
        string consentType,
        string[] grantTypes,
        string[] redirectUris,
        string[] postLogoutRedirectUris,
        string[] scopes)
    {
        var prefix = $"OpenIddict:Clients:{clientId}:";
        yield return new(prefix + "DisplayName", displayName);
        yield return new(prefix + "ClientType", clientType);
        yield return new(prefix + "ConsentType", consentType);

        foreach (var (name, values) in new[]
                 {
                     ("GrantTypes", grantTypes), ("RedirectUris", redirectUris),
                     ("PostLogoutRedirectUris", postLogoutRedirectUris), ("Scopes", scopes),
                 })
        {
            for (var i = 0; i < values.Length; i++)
            {
                yield return new($"{prefix}{name}:{i}", values[i]);
            }
        }
    }
}
