using ReusableAuth.Application.Features.Clients.Commands;
using ReusableAuth.Application.Features.Clients.Queries;
using ReusableAuth.Application.Features.Clients.Validators;
using ReusableAuth.Domain.Enums;

namespace ReusableAuth.UnitTests.Application.Clients;

public sealed class ClientValidatorTests
{
    private static CreateClientCommand Spa(
        string clientId = "shop-app",
        IReadOnlyList<ClientGrantType>? grants = null,
        IReadOnlyList<string>? redirectUris = null,
        IReadOnlyList<string>? scopes = null,
        string? displayName = "Shop",
        ClientType clientType = ClientType.Public) =>
        new(clientId, clientType, displayName, ClientConsentType.Implicit,
            grants ?? [ClientGrantType.AuthorizationCode],
            redirectUris ?? ["https://shop.example.com/callback"],
            null,
            scopes ?? ["openid"]);

    private static IEnumerable<string> FailingFields(CreateClientCommand command) =>
        new CreateClientCommandValidator().Validate(command).Errors.Select(error => error.PropertyName);

    [Fact]
    public void WellFormedRequest_Passes() =>
        Assert.True(new CreateClientCommandValidator().Validate(Spa()).IsValid);

    [Fact]
    public void ClientIdAndGrantTypes_AreRequired()
    {
        Assert.Contains("ClientId", FailingFields(Spa(clientId: "")));
        Assert.Contains("GrantTypes", FailingFields(Spa(grants: [])));
        Assert.Contains("GrantTypes",
            FailingFields(new CreateClientCommand("shop-app", ClientType.Public, null, ClientConsentType.Implicit, null, null, null, null)));
    }

    [Fact]
    public void UndefinedEnumValues_AreRejected()
    {
        Assert.Contains("ClientType", FailingFields(Spa(clientType: (ClientType)7)));
        Assert.Contains(FailingFields(Spa(grants: [(ClientGrantType)9])), field => field.StartsWith("GrantTypes", StringComparison.Ordinal));
        Assert.False(new SetClientStatusCommandValidator().Validate(new SetClientStatusCommand("shop-app", (ClientStatus)3)).IsValid);
    }

    [Fact]
    public void Sizes_AreLimited()
    {
        Assert.Contains("DisplayName", FailingFields(Spa(displayName: new string('x', 201))));
        Assert.Contains("RedirectUris",
            FailingFields(Spa(redirectUris: [.. Enumerable.Range(0, 21).Select(i => $"https://shop.example.com/cb{i}")])));
        Assert.Contains(FailingFields(Spa(redirectUris: ["https://shop.example.com/" + new string('x', 2000)])),
            field => field.StartsWith("RedirectUris", StringComparison.Ordinal));
        Assert.Contains(FailingFields(Spa(scopes: [""])), field => field.StartsWith("Scopes", StringComparison.Ordinal));
    }

    [Fact]
    public void Update_UsesTheSameRules() =>
        Assert.False(new UpdateClientCommandValidator().Validate(
            new UpdateClientCommand("shop-app", null, ClientConsentType.Implicit, [], null, null, null)).IsValid);

    [Fact]
    public void List_ChecksPaging() =>
        Assert.False(new ListClientsQueryValidator().Validate(new ListClientsQuery(PageSize: 500)).IsValid);
}
