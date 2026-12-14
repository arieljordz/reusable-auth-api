namespace ReusableAuth.API.Configuration;

/// <summary>
/// Browser origins (for example single-page apps) allowed to call the OAuth/OIDC endpoints that browsers call with
/// fetch: token, userinfo, revocation and discovery. Bound from "Cors". Exact origins only; no wildcards, no credentials.
/// The management API is not opened to other origins.
/// </summary>
public sealed class ProtocolCorsOptions
{
    public const string SectionName = "Cors";
    public const string PolicyName = "oidc-protocol";

    public List<string> AllowedOrigins { get; set; } = [];

    /// <summary>An origin is scheme://host[:port]: HTTPS, or HTTP only for loopback, with nothing after it.</summary>
    public static bool IsValidOrigin(string origin) =>
        Uri.TryCreate(origin, UriKind.Absolute, out var uri)
        && (uri.Scheme == Uri.UriSchemeHttps || (uri.Scheme == Uri.UriSchemeHttp && uri.IsLoopback))
        && uri.AbsolutePath == "/"
        && !origin.EndsWith('/')
        && string.IsNullOrEmpty(uri.Query)
        && string.IsNullOrEmpty(uri.Fragment)
        && string.IsNullOrEmpty(uri.UserInfo)
        && !origin.Contains('*');
}
