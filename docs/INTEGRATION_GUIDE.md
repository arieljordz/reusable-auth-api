# Integration guide

How to connect an application to ReusableAuth. Any certified OpenID Connect library works; this page gives the
settings every client needs, then a section per framework. Runnable samples for React, Angular, ASP.NET Core and
Node.js are in [`samples/`](../samples/README.md); the Next.js, FastAPI and mobile snippets below are examples that
are not part of the tested samples.

## Choose a flow

| Application | Client type | Flow |
|---|---|---|
| SPA (React, Angular, Vue), mobile, desktop | `Public` (no secret) | Authorization Code + PKCE (`S256`), refresh tokens via `offline_access` |
| Server-rendered web app (ASP.NET Core MVC, Next.js server, Express) | `Confidential` | Authorization Code + PKCE, with the client secret on the server only |
| Background service, API calling another API | `Confidential` | Client Credentials |

Never use a client secret in browser or mobile code. The implicit and password flows are not available.

## Register your API

If your application has its own API (a resource server), give it a scope and an audience, so access tokens can be
issued for it and it can refuse tokens meant for anything else. API scopes are configuration, like the identity
provider's other first-party settings:

```json
"OpenIddict": {
  "ApiScopes": {
    "orders.api": { "DisplayName": "Manage your orders", "Audience": "orders-api" }
  }
}
```

- The key (`orders.api`) is the scope clients request. `DisplayName` is shown on the consent page.
- `Audience` is the value your API checks in the token's `aud` claim (it defaults to the scope name). Several scopes
  may share one audience, for example `orders.read` and `orders.write` for `orders-api`.
- A token carries the audiences of the API scopes it was issued for, and nothing else, so it is useless at every other
  API. The scope is listed in the discovery document. Removing it from configuration deletes it at the next start.

Names are 3-100 lowercase letters, digits, `.`, `_`, `:` or `-`; the built-in scope names and the management API's
audience are reserved.

## Register the client

Register it through the client management API (`POST /api/v1/clients`, needs `Clients.Create`; see
[API_DOCUMENTATION.md](API_DOCUMENTATION.md#client-applications)), with the API scopes it may request:

```json
{ "clientId": "ecommerce-app", "clientType": "Public", "displayName": "E-commerce", "consentType": "Implicit",
  "grantTypes": [ "AuthorizationCode", "RefreshToken" ],
  "redirectUris": [ "https://shop.example.com/callback" ],
  "postLogoutRedirectUris": [ "https://shop.example.com/" ],
  "scopes": [ "openid", "profile", "email", "offline_access", "permissions", "orders.api" ] }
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
      "Scopes": [ "openid", "profile", "email", "offline_access", "permissions", "orders.api" ]
    }
  }
}
```

Redirect URIs must match exactly. The web origins of a public client's redirect URIs (here
`https://shop.example.com`) may call `/connect/token`, `/connect/userinfo` and `/connect/revoke` from the browser;
`Cors:AllowedOrigins` is only needed for other origins. `ConsentType` is `Implicit` for your own first-party apps,
`Explicit` to show a consent page.

## Client settings

| Setting | Value |
|---|---|
| Authority / issuer | `https://<identity-provider-host>/`, with the trailing slash (discovery at `/.well-known/openid-configuration`) |
| Client id | the registered id, for example `ecommerce-app` |
| Response type | `code` |
| PKCE | `S256` (required) |
| Scopes | `openid` plus what the client is registered for: `profile`, `email`, `offline_access` (refresh tokens), `permissions`, your API scopes |

Store tokens in memory or session storage rather than `localStorage`, and send the access token as
`Authorization: Bearer <token>`. Access tokens live 15 minutes; refresh tokens are rotated on every use, and reusing an
old one revokes the whole chain, so let your library do the refreshing and never refresh from two tabs at once with the
same token.

## Validating access tokens in your API

Access tokens are RS256-signed JWTs with the type `at+jwt`. Validate them with your framework's JWT middleware:

- **Issuer:** the identity provider URL from discovery.
- **Signing keys:** from the discovery document's `jwks_uri`, cached and refetched when an unknown key id appears.
  Keys rotate, so never pin them.
- **Audience:** your API's audience (`orders-api` above). Reject everything else.
- **Algorithm:** RS256 only. **Type:** `at+jwt`, so ID tokens cannot be used as access tokens.
- **Lifetime:** check `exp`, with little clock skew (30 seconds).

An access token stays valid until it expires even if the user logs out; refresh tokens stop working at once. APIs that
need immediate revocation call `/connect/introspect` as a confidential client.

Useful claims: `sub` (user id, or the client id for client credentials tokens), `client_id` (the application the token
was issued to), `scope`, `name` and `email` (with those scopes), and `permission`.

## Application permissions

Define what users may do in your application as permissions of your client, then grant them through roles:

1. An administrator creates them: `POST /api/v1/permissions` with `{ "clientId": "ecommerce-app", "name": "Products.Update" }`.
2. They grant them to roles (`POST /api/v1/roles/{id}/permissions`) and put users in those roles, or grant them to
   individual users (`POST /api/v1/users/{id}/permissions`).
3. Your client requests the `permissions` scope (it must be in the client's registered `Scopes`).
4. Access tokens then carry the user's permissions of **your** application in the `permission` claim, a string for
   one value and an array for several. Other applications' permissions, and ReusableAuth's own, are never included.
   The claim is in the access token only, not in the ID token or userinfo.

```json
{ "sub": "5b1f...", "client_id": "ecommerce-app", "aud": "orders-api", "scope": "openid permissions orders.api",
  "permission": [ "Orders.View", "Products.Update" ] }
```

The claim reflects the grants when the token was issued and is rebuilt on every refresh, so a change reaches your
API within one access token lifetime (15 minutes). Roles are platform-wide and only sent with the `roles` scope;
prefer permissions for authorization. Business rules (who owns an order, spending limits) stay in your application.

Make authorization decisions on the backend, in your own application. Never trust roles or permissions sent by the
browser; a browser app may use the claims only to show or hide parts of its UI.

## React

Sample: [`samples/react-spa`](../samples/react-spa) (Vite, [`oidc-client-ts`](https://github.com/authts/oidc-client-ts)).

```ts
import { UserManager, WebStorageStateStore } from 'oidc-client-ts';

export const userManager = new UserManager({
  authority: 'https://id.example.com/',
  client_id: 'ecommerce-app',
  redirect_uri: `${window.location.origin}/callback`,
  post_logout_redirect_uri: `${window.location.origin}/`,
  response_type: 'code', // PKCE is on by default
  scope: 'openid profile email offline_access permissions orders.api',
  userStore: new WebStorageStateStore({ store: window.sessionStorage }),
  automaticSilentRenew: true, // uses the refresh token
});

// Sign in:           userManager.signinRedirect()
// On /callback:      await userManager.signinRedirectCallback()   (once: a code can only be redeemed once)
// Call your API:     fetch(url, { headers: { Authorization: `Bearer ${user.access_token}` } })
// Sign out:          userManager.signoutRedirect({ id_token_hint: user.id_token })
```

React's StrictMode runs effects twice in development; guard the callback so the code is redeemed once (the sample
shows how). Read permissions from the access token, not `user.profile`.

## Angular

Sample: [`samples/angular-spa`](../samples/angular-spa) (Angular 21,
[`angular-auth-oidc-client`](https://github.com/damienbod/angular-auth-oidc-client)).

```ts
provideHttpClient(withInterceptors([authInterceptor()])),
provideAuth({
  config: {
    authority: 'https://id.example.com',
    clientId: 'ecommerce-app',
    redirectUrl: `${window.location.origin}/callback`,
    postLogoutRedirectUri: `${window.location.origin}/`,
    responseType: 'code',
    scope: 'openid profile email offline_access permissions orders.api',
    silentRenew: true,
    useRefreshToken: true,
    secureRoutes: ['https://orders.example.com'], // the interceptor adds the token for these URLs only
  },
}),
```

Call `oidcSecurityService.checkAuth()` at startup (it completes the sign-in on `/callback`), `authorize()` to sign in
and `logoff()` to sign out.

## Next.js

Use a server-side, **confidential** client: the browser only gets an HttpOnly session cookie, and tokens stay on the
server. With [Auth.js](https://authjs.dev/) (`next-auth` v5), as an example:

```ts
// auth.ts
import NextAuth from 'next-auth';

export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [
    {
      id: 'reusableauth',
      name: 'ReusableAuth',
      type: 'oidc',
      issuer: process.env.REUSABLEAUTH_ISSUER, // https://id.example.com/ (with the trailing slash)
      clientId: process.env.REUSABLEAUTH_CLIENT_ID,
      clientSecret: process.env.REUSABLEAUTH_CLIENT_SECRET,
      checks: ['pkce', 'state'],
      authorization: { params: { scope: 'openid profile email offline_access permissions orders.api' } },
    },
  ],
  callbacks: {
    // Keep the access token in the encrypted session to call your API from server components and route handlers.
    async jwt({ token, account }) {
      if (account) token.accessToken = account.access_token;
      return token;
    },
  },
});
```

Register the client with the redirect URI `https://<your-app>/api/auth/callback/reusableauth`. Refreshing the access
token (with `account.refresh_token` and `/connect/token`) is up to you in Auth.js; call your API from the server, not
the browser.

## ASP.NET Core

**An API** (sample: [`samples/dotnet-api`](../samples/dotnet-api)):

```csharp
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = "https://id.example.com/";
        options.Audience = "orders-api";
        options.MapInboundClaims = false;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidAudience = "orders-api",
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
            ValidTypes = ["at+jwt"],
            NameClaimType = "name",
            ClockSkew = TimeSpan.FromSeconds(30),
        };
    });

builder.Services.AddAuthorizationBuilder()
    .AddPolicy("Orders.View", policy => policy.RequireClaim("permission", "Orders.View"));
```

**A server-rendered web app** (MVC, Razor Pages, Blazor Server) signs users in with a confidential client and keeps them
signed in with its own cookie:

```csharp
builder.Services.AddAuthentication(options =>
    {
        options.DefaultScheme = CookieAuthenticationDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = OpenIdConnectDefaults.AuthenticationScheme;
    })
    .AddCookie()
    .AddOpenIdConnect(options =>
    {
        options.Authority = "https://id.example.com/";
        options.ClientId = "inventory-web";
        options.ClientSecret = builder.Configuration["ReusableAuth:ClientSecret"]; // from secrets
        options.ResponseType = "code";
        options.UsePkce = true;
        options.SaveTokens = true; // access and refresh tokens for calling your APIs
        options.MapInboundClaims = false;
        options.GetClaimsFromUserInfoEndpoint = true;
        options.Scope.Add("email");
        options.Scope.Add("offline_access");
        options.Scope.Add("orders.api");
        options.TokenValidationParameters.NameClaimType = "name";
    });
```

Register `https://<your-app>/signin-oidc` as the redirect URI and `https://<your-app>/signout-callback-oidc` as the
post-logout redirect URI.

## Node.js / Express

Sample: [`samples/node-api`](../samples/node-api) (Express 5, [`jose`](https://github.com/panva/jose)).

```js
import { createRemoteJWKSet, jwtVerify } from 'jose';

const discovery = await fetch('https://id.example.com/.well-known/openid-configuration').then((r) => r.json());
const keySet = createRemoteJWKSet(new URL(discovery.jwks_uri));

export async function authenticate(req, res, next) {
  const token = /^Bearer (.+)$/i.exec(req.headers.authorization ?? '')?.[1];
  if (!token) return res.status(401).set('WWW-Authenticate', 'Bearer').end();
  try {
    ({ payload: req.user } = await jwtVerify(token, keySet, {
      issuer: discovery.issuer, audience: 'orders-api', algorithms: ['RS256'], typ: 'at+jwt', clockTolerance: 30,
    }));
    next();
  } catch {
    res.status(401).set('WWW-Authenticate', 'Bearer error="invalid_token"').end();
  }
}

export const requirePermission = (name) => (req, res, next) =>
  [].concat(req.user.permission ?? []).includes(name) ? next() : res.status(403).end();
```

For a server-rendered Express app that signs users in, use [`openid-client`](https://github.com/panva/openid-client)
with a confidential client.

## Python / FastAPI

An example with [PyJWT](https://pyjwt.readthedocs.io/) (`pip install "pyjwt[crypto]" fastapi`):

```python
import jwt
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

ISSUER = "https://id.example.com/"
AUDIENCE = "orders-api"
jwks = jwt.PyJWKClient(f"{ISSUER}.well-known/jwks", cache_keys=True)
bearer = HTTPBearer()


def current_claims(credentials: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    token = credentials.credentials
    try:
        if jwt.get_unverified_header(token).get("typ") != "at+jwt":
            raise jwt.InvalidTokenError("Not an access token")
        key = jwks.get_signing_key_from_jwt(token)
        return jwt.decode(token, key.key, algorithms=["RS256"], audience=AUDIENCE, issuer=ISSUER, leeway=30,
                          options={"require": ["exp", "iss", "aud", "sub"]})
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid access token",
                            headers={"WWW-Authenticate": "Bearer"})


def require_permission(name: str):
    def check(claims: dict = Depends(current_claims)) -> dict:
        permissions = claims.get("permission", [])
        if isinstance(permissions, str):
            permissions = [permissions]
        if name not in permissions:
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"The {name} permission is required.")
        return claims
    return check


app = FastAPI()


@app.get("/api/orders")
def list_orders(claims: dict = Depends(require_permission("Orders.View"))):
    return [{"id": 1001, "owner": claims["sub"]}]
```

## Mobile apps (Android, iOS)

Register a **public** client with a private-use URI scheme in reverse-domain form as its redirect URI (for example
`com.example.shop:/callback`), or an HTTPS app link / universal link, and use [AppAuth](https://appauth.io/), which does
Authorization Code + PKCE in the system browser (never an embedded web view, which could read the password):

- **Android** ([AppAuth-Android](https://github.com/openid/AppAuth-Android)):
  `AuthorizationServiceConfiguration.fetchFromIssuer(Uri.parse("https://id.example.com/"))`, then an
  `AuthorizationRequest` with `ResponseTypeValues.CODE`, your client id, the redirect URI and the scopes. Store the
  refresh token with the Android Keystore (for example EncryptedSharedPreferences).
- **iOS** ([AppAuth-iOS](https://github.com/openid/AppAuth-iOS)):
  `OIDAuthorizationService.discoverConfiguration(forIssuer:)`, then `OIDAuthState.authState(byPresenting:presenting:)`.
  Store the auth state in the Keychain.

Request `offline_access` for refresh tokens. A native app is a public client: it has no secret, so anything it ships
with is public.

## Signing out

Send the user to the `end_session_endpoint` from discovery (`/connect/logout`) with `id_token_hint` and a registered
`post_logout_redirect_uri`. ReusableAuth asks the user to confirm, ends the sign-in session and revokes its tokens,
then redirects back. Other applications that shared the session keep their (short-lived) access tokens until they
expire, but their refresh tokens stop working, so they are signed out at their next renewal. There is no back-channel
logout notification yet.

## Troubleshooting

| Symptom | Cause |
|---|---|
| 401 from your API with a token that looks fine | Wrong audience: the token was not requested with your API's scope, or the API checks another `Audience`. Decode the token and compare `aud`. |
| `invalid_scope` from `/connect/authorize` or `/connect/token` | The scope is not configured under `OpenIddict:ApiScopes`, or the client is not registered for it. |
| `invalid_grant`: "The session this token belongs to has ended" | The user signed out (in any application) or the session was revoked. Sign in again. |
| `invalid_grant` on refresh, and the user is signed out everywhere | A refresh token was used twice (reuse detection revoked the chain). Make sure only one place refreshes. |
| The browser blocks the call to `/connect/token` (CORS) | The page's origin is not the origin of one of the client's redirect URIs, and not in `Cors:AllowedOrigins`. |
| The browser blocks the call to your API (CORS) | Your API needs its own CORS allowlist; ReusableAuth's does not apply to it. |
| Node.js: `self-signed certificate` / `unable to verify the first certificate` against `https://localhost:7139` | Node does not use the Windows or macOS trust store by default. Trust the dev certificate (`dotnet dev-certs https --trust`) and start Node with `--use-system-ca` (Node 22.15+), or export it (`dotnet dev-certs https -ep devcert.pem --format Pem`) and set `NODE_EXTRA_CA_CERTS`. |
| Permissions are missing in the SPA | They are in the access token, not the ID token or userinfo, and only with the `permissions` scope. |
