using System.Text.Json;
using OpenIddict.Abstractions;
using ReusableAuth.Domain.Enums;
using ReusableAuth.Infrastructure.OpenIddict;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace ReusableAuth.UnitTests.Infrastructure;

/// <summary>Field-level rule violations for the client API, and reading clients back from OpenIddict descriptors.</summary>
public sealed class ClientRegistrationTests
{
    private static OidcClientDefinition Spa() => new()
    {
        ClientType = ClientType.Public,
        GrantTypes = [ClientGrantType.AuthorizationCode, ClientGrantType.RefreshToken],
        RedirectUris = ["https://app.example.com/callback"],
        PostLogoutRedirectUris = ["https://app.example.com/"],
        Scopes = ["openid", "profile", "offline_access", OidcConstants.PermissionsScope],
    };

    private static IEnumerable<string> FieldsOf(string clientId, OidcClientDefinition client) =>
        OidcClientRules.Check(clientId, client).Select(violation => violation.Field);

    [Fact]
    public void Violations_NameTheRequestField()
    {
        Assert.Equal([OidcClientRules.Fields.ClientId], FieldsOf("Bad Id", Spa()));

        var badLogout = Spa();
        badLogout.PostLogoutRedirectUris = ["https://app.example.com/#fragment"];
        Assert.Equal([OidcClientRules.Fields.PostLogoutRedirectUris], FieldsOf("spa-app", badLogout));

        var wildcard = Spa();
        wildcard.RedirectUris = ["https://*.example.com/callback"];
        Assert.Equal([OidcClientRules.Fields.RedirectUris], FieldsOf("spa-app", wildcard));

        var publicService = Spa();
        publicService.GrantTypes.Add(ClientGrantType.ClientCredentials);
        Assert.Equal([OidcClientRules.Fields.GrantTypes], FieldsOf("spa-app", publicService));

        var noOfflineAccess = Spa();
        noOfflineAccess.Scopes.Remove("offline_access");
        Assert.Equal([OidcClientRules.Fields.Scopes], FieldsOf("spa-app", noOfflineAccess));
    }

    [Fact]
    public void StartupMessages_StillNameTheClient() =>
        Assert.All(OidcClientRules.Validate("Bad Id", Spa()), message => Assert.StartsWith("Client 'Bad Id': ", message));

    [Fact]
    public void Descriptor_ReadsBackAsTheRegisteredSettings()
    {
        var descriptor = OidcClientRules.ToDescriptor("spa-app", Spa());

        var client = ClientProperties.ToClientInfo(descriptor);

        Assert.Equal("spa-app", client.ClientId);
        Assert.Equal("spa-app", client.DisplayName);
        Assert.Equal(ClientType.Public, client.ClientType);
        Assert.Equal(ClientConsentType.Explicit, client.ConsentType);
        Assert.Equal([ClientGrantType.AuthorizationCode, ClientGrantType.RefreshToken], client.GrantTypes);
        Assert.Equal(["openid", "profile", OidcConstants.PermissionsScope, "offline_access"], client.Scopes);
        Assert.Equal(["https://app.example.com/callback"], client.RedirectUris);
        Assert.Equal(["https://app.example.com/"], client.PostLogoutRedirectUris);
    }

    [Fact]
    public void ServiceClients_ListNoOpenIdScope()
    {
        var descriptor = OidcClientRules.ToDescriptor("svc-app", new OidcClientDefinition
        {
            ClientType = ClientType.Confidential,
            ClientSecret = new string('s', OidcClientRules.MinimumSecretLength),
            ConsentType = ClientConsentType.Implicit,
            GrantTypes = [ClientGrantType.ClientCredentials],
            Scopes = [OidcConstants.ApiScope],
        });

        var client = ClientProperties.ToClientInfo(descriptor);

        Assert.Equal(ClientType.Confidential, client.ClientType);
        Assert.Equal(ClientConsentType.Implicit, client.ConsentType);
        Assert.Equal([ClientGrantType.ClientCredentials], client.GrantTypes);
        Assert.Equal([OidcConstants.ApiScope], client.Scopes);
    }

    [Fact]
    public void MissingMetadata_MeansAnActiveApiClient()
    {
        var client = ClientProperties.ToClientInfo(OidcClientRules.ToDescriptor("spa-app", Spa()));

        Assert.Equal(ClientStatus.Active, client.Status);
        Assert.Equal(ClientManagedBy.Api, client.ManagedBy);
        Assert.Null(client.CreatedAtUtc);
        Assert.Null(client.UpdatedAtUtc);
    }

    [Fact]
    public void Metadata_RoundTrips()
    {
        var descriptor = OidcClientRules.ToDescriptor("spa-app", Spa());
        var created = new DateTimeOffset(2026, 12, 14, 8, 30, 0, TimeSpan.FromHours(8));

        ClientProperties.SetStatus(descriptor, ClientStatus.Disabled);
        ClientProperties.SetManagedBy(descriptor, ClientManagedBy.Configuration);
        ClientProperties.SetTimestamp(descriptor, ClientProperties.CreatedAt, created);
        var client = ClientProperties.ToClientInfo(descriptor);

        Assert.Equal(ClientStatus.Disabled, client.Status);
        Assert.Equal(ClientManagedBy.Configuration, client.ManagedBy);
        Assert.Equal(created, client.CreatedAtUtc);
        Assert.Equal(TimeSpan.Zero, client.CreatedAtUtc!.Value.Offset);
    }

    [Fact]
    public void UnreadableMetadata_FallsBackToSafeDefaults()
    {
        var properties = new Dictionary<string, JsonElement>
        {
            [ClientProperties.Status] = JsonSerializer.SerializeToElement("Paused"),
            [ClientProperties.ManagedBy] = JsonSerializer.SerializeToElement(1),
            [ClientProperties.CreatedAt] = JsonSerializer.SerializeToElement("yesterday"),
        };

        Assert.Equal(ClientStatus.Active, ClientProperties.GetStatus(properties));
        Assert.Equal(ClientManagedBy.Api, ClientProperties.GetManagedBy(properties));
        Assert.Null(ClientProperties.GetTimestamp(properties, ClientProperties.CreatedAt));
    }

    [Fact]
    public void ConsentTypes_MapBothWays()
    {
        foreach (var (consent, expected) in new[]
                 {
                     (ClientConsentType.Explicit, ConsentTypes.Explicit),
                     (ClientConsentType.Implicit, ConsentTypes.Implicit),
                     (ClientConsentType.External, ConsentTypes.External),
                 })
        {
            var definition = Spa();
            definition.ConsentType = consent;
            var descriptor = OidcClientRules.ToDescriptor("spa-app", definition);

            Assert.Equal(expected, descriptor.ConsentType);
            Assert.Equal(consent, ClientProperties.ToClientInfo(descriptor).ConsentType);
        }
    }
}
