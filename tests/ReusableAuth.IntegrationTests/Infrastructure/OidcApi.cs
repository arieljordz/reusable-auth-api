using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace ReusableAuth.IntegrationTests.Infrastructure;

/// <summary>PKCE verifier and its S256 challenge.</summary>
public sealed record Pkce(string Verifier, string Challenge)
{
    public static Pkce Create()
    {
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var challenge = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
        return new Pkce(verifier, challenge);
    }
}

public sealed record TokenResponse(
    HttpStatusCode StatusCode,
    string? AccessToken,
    string? IdToken,
    string? RefreshToken,
    string? Error,
    string? ErrorDescription);

/// <summary>
/// A minimal OAuth 2.0 / OpenID Connect client for the tests: builds authorization requests, follows the redirects a
/// browser would, redeems codes and validates tokens with the published keys, like an external client would.
/// </summary>
public static partial class OidcApi
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public static string AuthorizeUrl(
        string clientId,
        string redirectUri,
        string scope,
        Pkce? pkce,
        string state = "test-state",
        string? nonce = "test-nonce",
        IDictionary<string, string?>? extra = null)
    {
        var parameters = new Dictionary<string, string?>
        {
            ["client_id"] = clientId,
            ["response_type"] = "code",
            ["redirect_uri"] = redirectUri,
            ["scope"] = scope,
            ["state"] = state,
            ["nonce"] = nonce,
        };

        if (pkce is not null)
        {
            parameters["code_challenge"] = pkce.Challenge;
            parameters["code_challenge_method"] = "S256";
        }

        foreach (var (key, value) in extra ?? new Dictionary<string, string?>())
        {
            parameters[key] = value;
        }

        return QueryHelpers.AddQueryString("/connect/authorize", parameters.Where(p => p.Value is not null)!);
    }

    /// <summary>Query parameters of a redirect sent back to the client application.</summary>
    public static Dictionary<string, string> RedirectParameters(this HttpResponseMessage response, string redirectUri)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!.ToString();
        Assert.StartsWith(redirectUri + "?", location);

        return QueryHelpers.ParseQuery(new Uri(location).Query).ToDictionary(p => p.Key, p => p.Value.ToString());
    }

    /// <summary>
    /// The error of a rejected authorization request. OpenIddict redirects errors to the client only once the redirect
    /// URI is verified; earlier failures are answered directly with 400. Either way no code may be issued.
    /// </summary>
    public static async Task<string> AuthorizationErrorAsync(this HttpResponseMessage response, string redirectUri)
    {
        if (response.StatusCode == HttpStatusCode.Redirect)
        {
            var parameters = response.RedirectParameters(redirectUri);
            Assert.False(parameters.ContainsKey("code"));
            return parameters["error"];
        }

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
        var body = await response.Content.ReadAsStringAsync(Ct);
        return ProtocolErrorInBody().Match(body) is { Success: true } match
            ? match.Groups[1].Value
            : throw new InvalidOperationException($"No protocol error in the response: {body}");
    }

    [GeneratedRegex("\"?error\"?\\s*[:=]\\s*\"?([a-z_]+)", RegexOptions.CultureInvariant)]
    private static partial Regex ProtocolErrorInBody();

    /// <summary>Requests a code for a browser that is already signed in and returns it (or fails the test).</summary>
    public static async Task<string> GetCodeAsync(
        this HttpClient browser, string clientId, string redirectUri, string scope, Pkce pkce)
    {
        var response = await browser.GetAsync(AuthorizeUrl(clientId, redirectUri, scope, pkce), Ct);
        var parameters = response.RedirectParameters(redirectUri);
        Assert.Equal("test-state", parameters["state"]);
        return parameters["code"];
    }

    public static Task<TokenResponse> RedeemCodeAsync(
        this HttpClient client, string clientId, string code, string redirectUri, string codeVerifier) =>
        client.TokenRequestAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "authorization_code",
            ["client_id"] = clientId,
            ["code"] = code,
            ["redirect_uri"] = redirectUri,
            ["code_verifier"] = codeVerifier,
        });

    public static Task<TokenResponse> RefreshAsync(this HttpClient client, string clientId, string refreshToken) =>
        client.TokenRequestAsync(new Dictionary<string, string>
        {
            ["grant_type"] = "refresh_token",
            ["client_id"] = clientId,
            ["refresh_token"] = refreshToken,
        });

    public static async Task<TokenResponse> TokenRequestAsync(this HttpClient client, Dictionary<string, string> form)
    {
        using var response = await client.PostAsync("/connect/token", new FormUrlEncodedContent(form), Ct);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Ct));
        var root = json.RootElement;

        string? Read(string name) => root.TryGetProperty(name, out var value) ? value.GetString() : null;

        return new TokenResponse(
            response.StatusCode, Read("access_token"), Read("id_token"), Read("refresh_token"),
            Read("error"), Read("error_description"));
    }

    /// <summary>
    /// Signs a new verified user in with the JSON login endpoint, then runs the authorization code + PKCE flow for
    /// <see cref="TestClients.Spa"/>. Returns the browser (still holding the session cookie) and the tokens.
    /// </summary>
    public static async Task<(HttpClient Browser, Guid UserId, string Email, TokenResponse Tokens)> SignInWithCodeFlowAsync(
        this ReusableAuthApiFactory factory, string scope = TestClients.SpaScopes)
    {
        var (browser, email, userId) = await factory.SignedInUserAsync();
        var pkce = Pkce.Create();
        var code = await browser.GetCodeAsync(TestClients.Spa, TestClients.SpaRedirectUri, scope, pkce);

        var tokens = await browser.RedeemCodeAsync(TestClients.Spa, code, TestClients.SpaRedirectUri, pkce.Verifier);
        Assert.Equal(HttpStatusCode.OK, tokens.StatusCode);
        Assert.Null(tokens.Error);

        return (browser, userId, email, tokens);
    }

    public static HttpRequestMessage WithBearer(this HttpRequestMessage request, string accessToken)
    {
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        return request;
    }

    public static Task<HttpResponseMessage> GetWithTokenAsync(this HttpClient client, string path, string accessToken) =>
        client.SendAsync(new HttpRequestMessage(HttpMethod.Get, path).WithBearer(accessToken), Ct);

    /// <summary>Validates a token's signature, issuer, audience and lifetime against the discovery document and JWKS.</summary>
    public static async Task<TokenValidationResult> ValidateJwtAsync(this HttpClient client, string token, string audience)
    {
        var discovery = await client.GetFromJsonAsync<JsonElement>("/.well-known/openid-configuration", Ct);
        var jwks = new JsonWebKeySet(await client.GetStringAsync(discovery.GetProperty("jwks_uri").GetString(), Ct));

        return await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = discovery.GetProperty("issuer").GetString(),
            ValidAudience = audience,
            IssuerSigningKeys = jwks.GetSigningKeys(),
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidTypes = ["JWT", "at+jwt"],
        });
    }

    // ----- HTML forms (login, consent, logout) -----

    [GeneratedRegex("name=\"__RequestVerificationToken\"[^>]*value=\"([^\"]+)\"", RegexOptions.CultureInvariant)]
    private static partial Regex AntiforgeryField();

    [GeneratedRegex("<input type=\"hidden\" name=\"([^\"]*)\" value=\"([^\"]*)\"", RegexOptions.CultureInvariant)]
    private static partial Regex HiddenField();

    public static string AntiforgeryToken(string html) =>
        WebUtility.HtmlDecode(AntiforgeryField().Match(html) is { Success: true } match
            ? match.Groups[1].Value
            : throw new InvalidOperationException("The page has no antiforgery token."));

    /// <summary>The hidden fields of a page's form (request parameters echoed back), plus its antiforgery token.</summary>
    public static Dictionary<string, string> FormFields(string html, bool includeAntiforgery = true)
    {
        var fields = HiddenField().Matches(html)
            .ToDictionary(m => WebUtility.HtmlDecode(m.Groups[1].Value), m => WebUtility.HtmlDecode(m.Groups[2].Value));
        if (includeAntiforgery)
        {
            fields["__RequestVerificationToken"] = AntiforgeryToken(html);
        }

        return fields;
    }

    public static Task<HttpResponseMessage> PostFormAsync(this HttpClient client, string path, Dictionary<string, string> fields) =>
        client.PostAsync(path, new FormUrlEncodedContent(fields), Ct);

    /// <summary>Follows one redirect that stays on the identity provider.</summary>
    public static Task<HttpResponseMessage> FollowAsync(this HttpClient client, HttpResponseMessage redirect)
    {
        Assert.Equal(HttpStatusCode.Redirect, redirect.StatusCode);
        return client.GetAsync(redirect.Headers.Location, Ct);
    }
}
