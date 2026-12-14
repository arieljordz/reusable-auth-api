# Integration guide

*Framework-specific examples (React, Angular, Next.js, ASP.NET Core, Node.js / Express, FastAPI, Android, iOS) are
written in Phase 8.* The OpenID Connect endpoints they rely on exist now; this page gives the settings every client
needs.

## Choose a flow

| Application | Client type | Flow |
|---|---|---|
| SPA (React, Angular, Vue), mobile, desktop | `Public` (no secret) | Authorization Code + PKCE (`S256`), refresh tokens via `offline_access` |
| Server-rendered web app (ASP.NET Core MVC, Next.js server, Express) | `Confidential` | Authorization Code + PKCE, with the client secret on the server only |
| Background service, API calling another API | `Confidential` | Client Credentials |

Never use a client secret in browser or mobile code.

## Register the client

Register it through the client management API (`POST /api/v1/clients`, needs `Clients.Create`; see
[API_DOCUMENTATION.md](API_DOCUMENTATION.md#client-applications)):

```json
{ "clientId": "ecommerce-app", "clientType": "Public", "displayName": "E-commerce", "consentType": "Implicit",
  "grantTypes": [ "AuthorizationCode", "RefreshToken" ],
  "redirectUris": [ "https://shop.example.com/callback" ],
  "postLogoutRedirectUris": [ "https://shop.example.com/" ],
  "scopes": [ "openid", "profile", "email", "offline_access", "permissions" ] }
```

For a confidential client (a server-side app or a service), the response contains the generated client secret, once:
store it in your secret manager straight away. Rotate it with `POST /api/v1/clients/{clientId}/secret`.

Or declare it in configuration, which suits first-party clients that ship with the identity provider. Configured
clients are re-applied at every startup and are read-only through the API:

```json
"OpenIddict": {
  "Clients": {
    "ecommerce-app": {
      "DisplayName": "E-commerce",
      "ClientType": "Public",
      "ConsentType": "Implicit",
      "GrantTypes": [ "AuthorizationCode", "RefreshToken" ],
      "RedirectUris": [ "https://shop.example.com/callback" ],
      "PostLogoutRedirectUris": [ "https://shop.example.com/" ],
      "Scopes": [ "openid", "profile", "email", "offline_access", "permissions" ]
    }
  }
}
```

Redirect URIs must match exactly. The web origins of a public client's redirect URIs (here
`https://shop.example.com`) may call `/connect/token`, `/connect/userinfo` and `/connect/revocation` from the browser;
`Cors:AllowedOrigins` is only needed for other origins. `ConsentType` is `Implicit` for your own first-party apps, `Explicit` to show a consent page.

## Client settings

Any certified OpenID Connect library works (for example `oidc-client-ts`, `angular-auth-oidc-client`, AppAuth for
Android/iOS, `Microsoft.AspNetCore.Authentication.OpenIdConnect`, `openid-client` for Node.js, `Authlib` for Python).

| Setting | Value |
|---|---|
| Authority / issuer | `https://<identity-provider-host>/` (discovery at `/.well-known/openid-configuration`) |
| Client id | the configured key, for example `ecommerce-app` |
| Response type | `code` |
| PKCE | `S256` (required) |
| Scopes | `openid` plus what the client is registered for |

Store tokens in memory (or the library's session storage) rather than `localStorage`, and send the access token as
`Authorization: Bearer <token>`.

## Validating access tokens in your API

Access tokens are RS256-signed JWTs. Validate them with your framework's JWT bearer middleware:

- Issuer: the identity provider URL; signing keys from its discovery document (they rotate, so do not pin them).
- Audience: the API resource the token was issued for. Today the only registered resource is `reusableauth-api`;
  registering scopes and audiences for your own APIs is not implemented yet, so validate the issuer, signature,
  lifetime and `client_id` (the application the token was issued to).
- Algorithm: RS256 only. Check expiry, and allow little clock skew.

An access token stays valid until it expires (15 minutes by default) even if the user logs out. APIs that need
immediate revocation can call `/connect/introspect` as a confidential client.

## Application permissions

Define what users may do in your application as permissions of your client, then grant them through roles:

1. An administrator creates them: `POST /api/v1/permissions` with `{ "clientId": "ecommerce-app", "name": "Products.Update" }`.
2. They grant them to roles (`POST /api/v1/roles/{id}/permissions`) and put users in those roles, or grant them to
   individual users (`POST /api/v1/users/{id}/permissions`).
3. Your client requests the `permissions` scope (it must be in the client's registered `Scopes`).
4. Access tokens then carry the user's permissions of **your** application in the `permission` claim, a string for
   one value and an array for several. Other applications' permissions, and ReusableAuth's own, are never included.

```json
{ "sub": "5b1f...", "client_id": "ecommerce-app", "scope": "openid permissions", "permission": [ "Orders.View", "Products.Update" ] }
```

Enforce them in your API from the validated token, for example in ASP.NET Core:

```csharp
builder.Services.AddAuthorization(options =>
    options.AddPolicy("Products.Update", policy => policy.RequireClaim("permission", "Products.Update")));

[Authorize(Policy = "Products.Update")]
public IActionResult UpdateProduct(...) { ... }
```

The claim reflects the grants when the token was issued and is rebuilt on every refresh, so a change reaches your
API within one access token lifetime (15 minutes). Roles are platform-wide and only sent with the `roles` scope;
prefer permissions for authorization. Business rules (who owns an order, spending limits) stay in your application.

Make authorization decisions on the backend, in your own application. Never trust roles or permissions sent by the
browser; a browser app may use the claims only to show or hide parts of its UI.
