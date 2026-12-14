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

Clients are registered in configuration for now (the client management API comes in Phase 6):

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
      "Scopes": [ "openid", "profile", "email", "offline_access", "reusableauth.api" ]
    }
  }
},
"Cors": { "AllowedOrigins": [ "https://shop.example.com" ] }
```

Redirect URIs must match exactly. Add the SPA's origin to `Cors:AllowedOrigins` so the browser can call
`/connect/token`. `ConsentType` is `Implicit` for your own first-party apps, `Explicit` to show a consent page.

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
  scopes and audiences for your own APIs come with client management (Phase 6).
- Algorithm: RS256 only. Check expiry, and allow little clock skew.

An access token stays valid until it expires (15 minutes by default) even if the user logs out. APIs that need
immediate revocation can call `/connect/introspect` as a confidential client.

Make authorization decisions on the backend, in your own application. Never trust roles or permissions sent by the
browser.
