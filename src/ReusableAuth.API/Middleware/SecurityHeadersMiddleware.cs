namespace ReusableAuth.API.Middleware;

/// <summary>
/// Browser hardening headers on every response. The identity provider's pages (login, consent, logout) must never be
/// framed (clickjacking) and must not leak URLs, which can carry authorization codes, through the Referer header.
/// </summary>
internal sealed class SecurityHeadersMiddleware(RequestDelegate next)
{
    /// <summary>
    /// The hosted pages load nothing from elsewhere and run no script. Inline styles are allowed for the layout's
    /// stylesheet. No form-action: the consent form's redirect to the client's registered redirect URI must be allowed.
    /// </summary>
    internal const string ContentSecurityPolicy =
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'";

    public Task InvokeAsync(HttpContext context)
    {
        context.Response.OnStarting(() =>
        {
            var headers = context.Response.Headers;
            headers.XContentTypeOptions = "nosniff";
            headers.XFrameOptions = "DENY";
            headers["Referrer-Policy"] = "no-referrer";

            // Swagger UI (Development only) needs its own scripts.
            if (!context.Request.Path.StartsWithSegments("/swagger"))
            {
                headers.ContentSecurityPolicy = ContentSecurityPolicy;
            }

            // Account data and tokens must not be kept by browsers or proxies, unless an endpoint chose otherwise.
            if (!headers.ContainsKey("Cache-Control"))
            {
                headers.CacheControl = "no-store";
            }

            return Task.CompletedTask;
        });

        return next(context);
    }
}
