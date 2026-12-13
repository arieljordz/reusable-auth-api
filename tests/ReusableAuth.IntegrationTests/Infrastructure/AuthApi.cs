using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using ReusableAuth.Application.Common.Models;

namespace ReusableAuth.IntegrationTests.Infrastructure;

/// <summary>Small helpers for driving the account endpoints from tests.</summary>
public static class AuthApi
{
    public const string Password = "Str0ng!Passw0rd#";
    public const string VerifySubject = "Verify";
    public const string ResetSubject = "Reset";

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public static string NewEmail() => $"user-{Guid.NewGuid():N}@example.test";

    public static Task<HttpResponseMessage> PostAsync(this HttpClient client, string path, object? body = null) =>
        client.PostAsJsonAsync(path, body ?? new { }, Json, Ct);

    public static async Task<ApiResponse<T>> ReadApiAsync<T>(this HttpResponseMessage response) =>
        (await response.Content.ReadFromJsonAsync<ApiResponse<T>>(Json, Ct))!;

    public static Task<HttpResponseMessage> RegisterAsync(this HttpClient client, string email, string password = Password) =>
        client.PostAsync("/api/v1/auth/register", new { email, password, firstName = "Test" });

    public static Task<HttpResponseMessage> LoginAsync(
        this HttpClient client, string email, string password = Password, bool rememberMe = false) =>
        client.PostAsync("/api/v1/auth/login", new { email, password, rememberMe });

    /// <summary>Registers and verifies a new account through the API. Returns its email and id.</summary>
    public static async Task<(string Email, Guid UserId)> CreateVerifiedUserAsync(this ReusableAuthApiFactory factory)
    {
        using var client = factory.CreateBrowserClient();
        var email = NewEmail();

        var register = await client.RegisterAsync(email);
        Assert.Equal(HttpStatusCode.Accepted, register.StatusCode);

        var (userId, token) = factory.Emails.LatestLink(email, VerifySubject);
        var verify = await client.PostAsync("/api/v1/auth/verify-email", new { userId, token });
        Assert.Equal(HttpStatusCode.OK, verify.StatusCode);

        return (email, userId);
    }

    /// <summary>A new verified user, signed in on a new client.</summary>
    public static async Task<(HttpClient Client, string Email, Guid UserId)> SignedInUserAsync(this ReusableAuthApiFactory factory)
    {
        var (email, userId) = await factory.CreateVerifiedUserAsync();
        var client = factory.CreateBrowserClient();
        var login = await client.LoginAsync(email);
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        return (client, email, userId);
    }
}
