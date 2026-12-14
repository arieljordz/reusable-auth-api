using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using ReusableAuth.IntegrationTests.Infrastructure;

namespace ReusableAuth.IntegrationTests.Oidc;

[Collection(ApiCollection.Name)]
public sealed class DiscoveryTests(ReusableAuthApiFactory factory)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static string[] Strings(JsonElement document, string name) =>
        [.. document.GetProperty(name).EnumerateArray().Select(item => item.GetString()!)];

    [Fact]
    public async Task Discovery_AdvertisesOnlyTheSupportedFlows()
    {
        using var client = factory.CreateBrowserClient();

        var document = await client.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration", Ct);

        Assert.Equal("https://localhost/", document.GetProperty("issuer").GetString());
        Assert.Equal("https://localhost/connect/authorize", document.GetProperty("authorization_endpoint").GetString());
        Assert.Equal("https://localhost/connect/token", document.GetProperty("token_endpoint").GetString());
        Assert.Equal("https://localhost/connect/userinfo", document.GetProperty("userinfo_endpoint").GetString());
        Assert.Equal("https://localhost/connect/logout", document.GetProperty("end_session_endpoint").GetString());
        Assert.Equal("https://localhost/connect/revoke", document.GetProperty("revocation_endpoint").GetString());
        Assert.Equal("https://localhost/connect/introspect", document.GetProperty("introspection_endpoint").GetString());

        Assert.Equal(["authorization_code", "client_credentials", "refresh_token"], Strings(document, "grant_types_supported").Order());
        Assert.Equal(["code"], Strings(document, "response_types_supported"));
        Assert.Equal(["S256"], Strings(document, "code_challenge_methods_supported"));
        Assert.Contains("RS256", Strings(document, "id_token_signing_alg_values_supported"));
        Assert.Contains("reusableauth.api", Strings(document, "scopes_supported"));
        Assert.Contains("offline_access", Strings(document, "scopes_supported"));
    }

    [Fact]
    public async Task Jwks_PublishesPublicRsaSigningKeysOnly()
    {
        using var client = factory.CreateBrowserClient();

        var jwks = await client.GetFromJsonAsync<JsonElement>("/.well-known/jwks", Ct);
        var keys = jwks.GetProperty("keys").EnumerateArray().ToList();

        Assert.NotEmpty(keys);
        Assert.All(keys, key =>
        {
            Assert.Equal("RSA", key.GetProperty("kty").GetString());
            Assert.Equal("sig", key.GetProperty("use").GetString());
            Assert.False(key.TryGetProperty("d", out _), "The private exponent must never be published.");
        });
    }

    [Fact]
    public async Task Discovery_AllowsConfiguredBrowserOriginsOnly()
    {
        using var client = factory.CreateBrowserClient();

        async Task<HttpResponseMessage> PreflightAsync(string origin)
        {
            var request = new HttpRequestMessage(HttpMethod.Options, "/connect/token");
            request.Headers.Add("Origin", origin);
            request.Headers.Add("Access-Control-Request-Method", "POST");
            request.Headers.Add("Access-Control-Request-Headers", "content-type");
            return await client.SendAsync(request, Ct);
        }

        var allowed = await PreflightAsync(TestClients.SpaOrigin);
        var denied = await PreflightAsync("https://evil.example.test");

        Assert.Equal(HttpStatusCode.NoContent, allowed.StatusCode);
        Assert.Equal(TestClients.SpaOrigin, allowed.Headers.GetValues("Access-Control-Allow-Origin").Single());
        Assert.False(allowed.Headers.Contains("Access-Control-Allow-Credentials"));
        Assert.False(denied.Headers.Contains("Access-Control-Allow-Origin"));
    }

    [Fact]
    public async Task ManagementApi_IsNotOpenedToOtherOrigins()
    {
        using var client = factory.CreateBrowserClient();
        var request = new HttpRequestMessage(HttpMethod.Options, "/api/v1/users/me");
        request.Headers.Add("Origin", TestClients.SpaOrigin);
        request.Headers.Add("Access-Control-Request-Method", "GET");

        var response = await client.SendAsync(request, Ct);

        Assert.False(response.Headers.Contains("Access-Control-Allow-Origin"));
    }
}
