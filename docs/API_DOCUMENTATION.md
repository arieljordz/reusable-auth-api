# API documentation

## Conventions

- Management APIs are versioned under `/api/v1`, with lowercase routes. Request and response bodies are JSON; enums are strings.
- OAuth 2.0 / OpenID Connect protocol endpoints (`/connect/*`, `/.well-known/*`) are served by OpenIddict and follow
  the protocol specifications, not the envelope below. See [OpenID Connect endpoints](#openid-connect-endpoints).
- Swagger UI is available at `/swagger` in Development only. Use **Authorize** to sign in through `/connect/authorize`
  as the `swagger-ui` client (Authorization Code + PKCE), or paste an access token. Calling `POST /api/v1/auth/login`
  from Swagger also works, since the session cookie is sent on the same origin.
- Every management endpoint requires authentication unless marked **anonymous** below.

## Authentication

Management endpoints accept either of:

- **Bearer access token** (`Authorization: Bearer <jwt>`) issued by ReusableAuth with the `reusableauth.api` scope
  (audience `reusableauth-api`). Tokens issued for other APIs are rejected with 401.
- **Session cookie** `__Host-ReusableAuth.Session` (HttpOnly, Secure, SameSite=Lax), set by `POST /api/v1/auth/login`
  or the hosted login page. Used by ReusableAuth's own pages and same-origin tools.

When an `Authorization: Bearer` header is present, only the token is considered.

Client applications never send user passwords to obtain tokens (the password grant is deliberately not supported).
They use the Authorization Code + PKCE flow, which signs the user in on ReusableAuth's own login page.

## Response envelope

Success:

```json
{ "success": true, "message": "Operation completed successfully.", "data": { }, "errors": null }
```

Failure:

```json
{ "success": false, "message": "Validation failed.", "data": null,
  "errors": [ { "field": "email", "message": "A valid email address is required." } ] }
```

Status codes: 200, 202, 400 (validation), 401 (not signed in or bad credentials), 403, 404, 409, 429 (rate limited,
with a `Retry-After` header), 500 (generic message only). See
[ARCHITECTURE.md](ARCHITECTURE.md#error-handling-and-response-contract) for the mapping.

## Endpoint catalog

| Method | Path | Auth | Rate limit | Success |
|---|---|---|---|---|
| POST | `/api/v1/auth/register` | anonymous | authentication | 202 |
| POST | `/api/v1/auth/login` | anonymous | authentication | 200 + cookie |
| POST | `/api/v1/auth/logout` | session | | 200 |
| POST | `/api/v1/auth/verify-email` | anonymous | authentication | 200 |
| POST | `/api/v1/auth/resend-verification` | anonymous | account-email | 202 |
| POST | `/api/v1/auth/forgot-password` | anonymous | account-email | 202 |
| POST | `/api/v1/auth/reset-password` | anonymous | authentication | 200 |
| POST | `/api/v1/auth/change-password` | session | authentication | 200 |
| GET | `/api/v1/sessions` | session | | 200 |
| DELETE | `/api/v1/sessions/{id}` | session | | 200 |
| POST | `/api/v1/sessions/revoke-others` | session | | 200 |
| GET | `/api/v1/users/me` | session | | 200 |
| GET | `/api/v1/users` | `Users.View` | | 200 (paged) |
| GET | `/api/v1/users/{id}` | `Users.View` | | 200 |
| POST | `/api/v1/users/{id}/permissions` | `Permissions.Assign` | | 200 |
| DELETE | `/api/v1/users/{id}/permissions/{permissionId}` | `Permissions.Assign` | | 200 |
| GET | `/api/v1/roles` | `Roles.View` | | 200 (paged) |
| GET | `/api/v1/roles/{id}` | `Roles.View` | | 200 |
| POST | `/api/v1/roles` | `Roles.Create` | | 201 |
| PUT | `/api/v1/roles/{id}` | `Roles.Update` | | 200 |
| DELETE | `/api/v1/roles/{id}` | `Roles.Delete` | | 200 |
| GET | `/api/v1/roles/{id}/users` | `Roles.View` | | 200 (paged) |
| POST | `/api/v1/roles/{id}/users` | `Roles.Assign` | | 200 |
| DELETE | `/api/v1/roles/{id}/users/{userId}` | `Roles.Assign` | | 200 |
| POST | `/api/v1/roles/{id}/permissions` | `Permissions.Assign` | | 200 |
| DELETE | `/api/v1/roles/{id}/permissions/{permissionId}` | `Permissions.Assign` | | 200 |
| GET | `/api/v1/permissions` | `Permissions.View` | | 200 (paged) |
| GET | `/api/v1/permissions/{id}` | `Permissions.View` | | 200 |
| POST | `/api/v1/permissions` | `Permissions.Create` | | 201 |
| PUT | `/api/v1/permissions/{id}` | `Permissions.Update` | | 200 |
| GET | `/api/v1/clients` | `Clients.View` | | 200 (paged) |
| GET | `/api/v1/clients/{clientId}` | `Clients.View` | | 200 |
| POST | `/api/v1/clients` | `Clients.Create` | | 201 |
| PUT | `/api/v1/clients/{clientId}` | `Clients.Update` | | 200 |
| PUT | `/api/v1/clients/{clientId}/status` | `Clients.Update` | | 200 |
| POST | `/api/v1/clients/{clientId}/secret` | `Clients.Update` | | 200 |
| DELETE | `/api/v1/clients/{clientId}` | `Clients.Delete` | | 200 |
| GET | `/api/v1/audit-logs` | `AuditLogs.View` | | 200 (paged) |
| GET | `/health/live` | anonymous | | 200 `Healthy` (plain text): the process answers |
| GET | `/health/ready` | anonymous | | 200 `Healthy`, or 503 `Unhealthy` when the database is unreachable |
| GET | `/health` | anonymous | | Every check: 200 `Healthy` or 503 `Unhealthy` |

"session" means a session cookie or a bearer access token (see [Authentication](#authentication)). With a bearer
token, `logout` ends the sign-in session the token belongs to, and with it every token of that session. A permission
name (`Users.View`, ...) means a session whose user holds that platform permission; otherwise the answer is 401 (not
signed in) or 403. See [Roles and permissions](#roles-and-permissions).

Rate limits are per client IP, fixed windows: **authentication** 10 requests/minute, **account-email** 5 requests per
15 minutes, **token** 60 requests/minute, plus a **global** 300 requests/minute for every endpoint except the `/health` probes
(configurable under `RateLimiting`). Verification and reset emails are additionally limited to one per
account every 2 minutes (`Account:EmailCooldown`); extra requests still get 202 but send nothing.

### POST /api/v1/auth/register

```json
{ "email": "ada@example.com", "password": "Str0ng!Passw0rd#", "firstName": "Ada", "lastName": "Lovelace" }
```

202, always the same message, whether or not the email is already registered (the owner of an existing account gets
a notice email instead). 400 for invalid input or a password that fails the policy:

```json
{ "success": false, "message": "Validation failed.", "data": null,
  "errors": [ { "field": "password", "message": "Passwords must have at least one non alphanumeric character." } ] }
```

The account gets the `User` role only; the request cannot choose roles. A verification email is sent with a link to
`Account:EmailVerificationUrl?userId=...&token=...`.

### POST /api/v1/auth/verify-email

```json
{ "userId": "5b1f...", "token": "Q2ZESjhP..." }
```

200 `Email address verified.` 400 with field `token` if the token is invalid, expired (24 hours) or already used.

### POST /api/v1/auth/resend-verification · POST /api/v1/auth/forgot-password

```json
{ "email": "ada@example.com" }
```

202 with a fixed message. Resend only sends to unverified, active accounts; forgot-password only to verified, active
accounts. Reset links point to `Account:PasswordResetUrl?userId=...&token=...`.

### POST /api/v1/auth/reset-password

```json
{ "userId": "5b1f...", "token": "Q2ZESjhP...", "newPassword": "N3w!Passw0rd#xyz" }
```

200, then every session of the account is signed out and any lockout is cleared. 400 with field `token` if the
token is invalid, expired (1 hour) or already used; 400 with field `newPassword` if the password fails the policy
(the token stays usable in that case).

### POST /api/v1/auth/login

```json
{ "email": "ada@example.com", "password": "Str0ng!Passw0rd#", "rememberMe": false }
```

200:

```json
{ "success": true, "message": "Signed in successfully.",
  "data": { "userId": "5b1f...", "sessionId": "a3c9...", "expiresAtUtc": "2026-12-14T03:00:00+00:00" }, "errors": null }
```

The session lasts 12 hours (session cookie), or 14 days with `rememberMe` (persistent cookie), and is never extended.

- 401 `Invalid email or password.` for an unknown email, a wrong password **or a temporarily locked account**.
- 403 `The email address has not been verified.` or `This account is disabled.`, only once the password was correct.

### POST /api/v1/auth/change-password

```json
{ "currentPassword": "Str0ng!Passw0rd#", "newPassword": "N3w!Passw0rd#xyz" }
```

200; other sessions are signed out, the current one stays. 400 with field `currentPassword` when it is wrong, or
`newPassword` when it fails the policy or equals the current password.

### GET /api/v1/sessions

```json
{ "success": true, "message": "Operation completed successfully.", "data": [
  { "id": "a3c9...", "createdAtUtc": "...", "lastSeenAtUtc": "...", "expiresAtUtc": "...", "isPersistent": false,
    "ipAddress": "203.0.113.7", "userAgent": "Mozilla/5.0 ...", "clientId": null, "isCurrent": true } ], "errors": null }
```

`lastSeenAtUtc` is refreshed at most every 5 minutes.

### DELETE /api/v1/sessions/{id} · POST /api/v1/sessions/revoke-others

Revoke one session (404 if it is not an active session of the caller), or all but the current one
(`data: { "revoked": 2 }`). Revoked sessions stop working on their next request.

### GET /api/v1/users/me

```json
{ "success": true, "message": "Operation completed successfully.", "data": {
  "id": "5b1f...", "email": "ada@example.com", "firstName": "Ada", "lastName": "Lovelace", "emailConfirmed": true,
  "status": "Active", "roles": [ "User" ], "permissions": [], "createdAtUtc": "...", "lastLoginAtUtc": "..." },
  "errors": null }
```

`permissions` lists the platform permissions the user holds now (useful to show or hide admin features).

## Roles and permissions

**Platform permissions** guard this API and are fixed: `Users.View`, `Roles.View`, `Roles.Create`, `Roles.Update`,
`Roles.Delete`, `Roles.Assign`, `Permissions.View`, `Permissions.Create`, `Permissions.Update`, `Permissions.Assign`,
`Clients.View`, `Clients.Create`, `Clients.Update`, `Clients.Delete`.
The Admin role holds all of them; SuperAdmin holds all of them implicitly. **Application permissions** belong to one
client application (for example `Products.View` of `ecommerce-app`); they are created here and reach the application
in access tokens (see [Access token claims](#access-token-claims)). Grant either kind to roles or directly to users.

Permissions are checked against the database on every request, so a change applies to the user's next request, even
with an access token issued before it.

Beyond the endpoint permission, these rules apply (403 with the reason as `message`):

- Only a SuperAdmin can add or remove members of the SuperAdmin and Admin roles, change those roles, or change the
  roles or direct permissions of a user who has one of them.
- Platform permissions can only be granted or revoked by someone who holds them, directly or as part of a role's
  membership. Application permissions have no such rule; `Permissions.Assign` covers them.
- The last SuperAdmin cannot be removed from the role (409).

### Collections

List endpoints take `page` (from 1, default 1), `pageSize` (1-100, default 20) and, where noted, `search`:

```json
{ "success": true, "message": "Operation completed successfully.", "data": {
  "items": [ ... ], "page": 1, "pageSize": 20, "totalCount": 42, "totalPages": 3 }, "errors": null }
```

`GET /api/v1/users?search=ada` matches the start of the email, first name or last name. `GET /api/v1/roles?search=ed`
matches the start of the role name. `GET /api/v1/permissions` also takes `clientId` (one application) or
`platform=true|false`.

### POST /api/v1/roles · PUT /api/v1/roles/{id}

```json
{ "name": "Content Editors", "description": "Edit and publish articles." }
```

Names: up to 64 characters, start with a letter, then letters, digits, spaces, `.`, `_`, `-`; unique ignoring case
(409 otherwise). System roles (SuperAdmin, Admin, Manager, User) keep their name and cannot be deleted (409). A role
that still has members cannot be deleted (409). Responses carry the role:

```json
{ "id": "1d2c...", "name": "Content Editors", "description": "Edit and publish articles.", "isSystemRole": false,
  "userCount": 0, "createdAtUtc": "...", "updatedAtUtc": null }
```

`GET /api/v1/roles/{id}` adds `permissions` (the permissions granted to the role).

### POST /api/v1/roles/{id}/users

```json
{ "userId": "5b1f..." }
```

Adds the user to the role (`message`: "User added to the role." or "The user already has this role.").
`DELETE /api/v1/roles/{id}/users/{userId}` removes them (404 if they did not have it).

### POST /api/v1/permissions · PUT /api/v1/permissions/{id}

```json
{ "clientId": "ecommerce-app", "name": "Products.View", "description": "See the product catalog." }
```

`clientId` must be a registered client application (400 otherwise) and cannot be changed later. Names are
dot-separated segments that start with a letter (`Products.View`, `Orders.Refund.Approve`), up to 128 characters,
unique per application ignoring case. Platform permissions cannot be created or changed (409).

```json
{ "id": "7f3e...", "name": "Products.View", "description": "See the product catalog.", "clientId": "ecommerce-app",
  "isPlatform": false, "createdAtUtc": "...", "updatedAtUtc": null }
```

### POST /api/v1/roles/{id}/permissions · POST /api/v1/users/{id}/permissions

```json
{ "permissionId": "7f3e..." }
```

Grants the permission to the role or (directly) to the user; granting it again succeeds without change. The matching
`DELETE .../permissions/{permissionId}` revokes it (404 if it was not granted that way).

### GET /api/v1/users/{id}

```json
{ "id": "5b1f...", "email": "ada@example.com", "firstName": "Ada", "lastName": "Lovelace", "emailConfirmed": true,
  "status": "Active", "createdAtUtc": "...", "lastLoginAtUtc": "...",
  "roles": [ "Content Editors", "User" ],
  "directPermissions": [ { "id": "7f3e...", "name": "Products.View", "clientId": "ecommerce-app", ... } ],
  "platformPermissions": [] }
```

`platformPermissions` is everything the user holds on the platform now, through roles or directly.

## Client applications

Every application that signs users in through ReusableAuth, or calls APIs with client credentials, is a registered
client. Clients declared under `OpenIddict:Clients` in configuration are re-applied at every startup and are
read-only here (`managedBy: "Configuration"`, 409 on any change); remove one from configuration to manage it here.

### POST /api/v1/clients

A browser or mobile app (public client, authorization code + PKCE):

```json
{ "clientId": "ecommerce-app", "clientType": "Public", "displayName": "E-commerce", "consentType": "Implicit",
  "grantTypes": [ "AuthorizationCode", "RefreshToken" ],
  "redirectUris": [ "https://shop.example.com/callback" ],
  "postLogoutRedirectUris": [ "https://shop.example.com/" ],
  "scopes": [ "openid", "profile", "email", "offline_access", "permissions" ] }
```

A backend service (confidential client, client credentials):

```json
{ "clientId": "inventory-worker", "clientType": "Confidential", "consentType": "Implicit",
  "grantTypes": [ "ClientCredentials" ], "scopes": [ "reusableauth.api" ] }
```

| Field | Rules |
|---|---|
| `clientId` | 3-100 lowercase letters, digits, `.`, `_`, `-`; unique (409). Cannot change later. |
| `clientType` | `Public` (no secret: SPAs, mobile, desktop) or `Confidential` (keeps a secret: servers). Cannot change later. |
| `consentType` | `Explicit` (consent page), `Implicit` (none; first-party apps only) or `External` (only users already authorized). |
| `grantTypes` | `AuthorizationCode`, `RefreshToken` (needs `AuthorizationCode`), `ClientCredentials` (confidential only). |
| `redirectUris`, `postLogoutRedirectUris` | Authorization code clients only, at most 20 each. Exact HTTPS URLs, HTTP only on loopback, or a private-use scheme (`com.example.app:/callback`). No wildcards or fragments. |
| `scopes` | `openid`, `profile`, `email`, `roles`, `permissions`, `offline_access` (with `RefreshToken`, and only then) need the authorization code grant; `reusableauth.api` is allowed for any client. |

Errors name the field (`"field": "redirectUris"`). The response is 201 with the client and, for a confidential
client, its generated secret (`Cache-Control: no-store`). **This is the only time the secret is shown**; only its
hash is stored.

```json
{ "success": true, "message": "Client application registered.", "data": {
  "client": { "clientId": "inventory-worker", "displayName": "inventory-worker", "clientType": "Confidential",
    "consentType": "Implicit", "status": "Active", "managedBy": "Api", "grantTypes": [ "ClientCredentials" ],
    "redirectUris": [], "postLogoutRedirectUris": [], "scopes": [ "reusableauth.api" ],
    "createdAtUtc": "...", "updatedAtUtc": null },
  "clientSecret": "Xq3...43 characters..." }, "errors": null }
```

`scopes` in responses are what the client may request: authorization code clients always include `openid`, and
`offline_access` appears exactly when `RefreshToken` is granted.

### GET /api/v1/clients · GET /api/v1/clients/{clientId}

Paged (`page`, `pageSize`, `search` matching the start of the client id or display name), ordered by client id. Each
item is the `client` object above. Secrets are never returned.

### PUT /api/v1/clients/{clientId}

The same body as POST without `clientId` and `clientType`; it replaces the settings. If the change removes a grant type
or scope (or the endpoints that come with them), the client's tokens and authorizations are revoked so the reduced
access applies at once, and `message` says so. Other changes (display name, consent type, added redirect URIs or
scopes) leave issued tokens alone.

### PUT /api/v1/clients/{clientId}/status

```json
{ "status": "Disabled" }
```

A disabled client cannot start sign-ins (`unauthorized_client`), redeem codes or refresh tokens, use client credentials
or introspect tokens (`invalid_client`); all its tokens and authorizations are revoked, and its origin is no longer
allowed by CORS. `{ "status": "Active" }` enables it again; users sign in again from scratch.

### POST /api/v1/clients/{clientId}/secret

Confidential clients only (409 for public clients). Generates a new secret and returns it once
(`data: { "clientId": "...", "clientSecret": "..." }`); the old secret stops working immediately. Tokens already
issued stay valid until they expire; disable and re-enable the client to revoke them as well.

### DELETE /api/v1/clients/{clientId}

Deletes the client together with its tokens, authorizations and application permissions (and those permissions'
role and user grants), in one transaction.

## Audit logs

### GET /api/v1/audit-logs

Security events, newest first (`AuditLogs.View`). Query parameters, all optional: `userId` (the account concerned),
`actorId` (who acted), `eventType` (exact, for example `auth.login_failed`), `clientId`, `succeeded`, `from`
(inclusive) and `to` (exclusive) as ISO 8601 times, `page`, `pageSize`. `to` must be later than `from` (400 otherwise).
The event catalog is in [SECURITY.md](SECURITY.md#audit-logging-and-monitoring).

```http
GET /api/v1/audit-logs?userId=8f6c1a52-3d0e-4f7b-9a41-2c5e7d9b1f03&eventType=auth.login_failed&pageSize=20
```

```json
{
  "success": true,
  "message": "Operation completed successfully.",
  "data": {
    "items": [
      {
        "id": "0193c4a2-7f10-7c3e-9b2a-5d4e6f708192",
        "occurredAtUtc": "2026-12-14T09:21:05.412+00:00",
        "eventType": "auth.login_failed",
        "succeeded": false,
        "userId": "8f6c1a52-3d0e-4f7b-9a41-2c5e7d9b1f03",
        "actorId": null,
        "clientId": null,
        "ipAddress": "203.0.113.24",
        "userAgent": "Mozilla/5.0 ...",
        "targetType": null,
        "targetId": null,
        "details": { "reason": "invalid_credentials" }
      }
    ],
    "page": 1,
    "pageSize": 20,
    "totalCount": 1
  },
  "errors": null
}
```

Entries contain IP addresses and user agents (personal data). Nothing in them is a password, token or secret.

## OpenID Connect endpoints

Standard protocol endpoints, served by OpenIddict. Clients should read them from discovery rather than hard-coding them.

| Method | Path | Purpose |
|---|---|---|
| GET | `/.well-known/openid-configuration` | Discovery document (issuer, endpoints, supported scopes and algorithms). |
| GET | `/.well-known/jwks` | Public signing keys (RSA) for validating ID and access tokens. |
| GET, POST | `/connect/authorize` | Starts sign-in. Redirects to the hosted login page (`/account/login`) and, for `Explicit` clients, a consent page. |
| POST | `/connect/token` | Exchanges a code (with `code_verifier`), a refresh token, or client credentials for tokens. |
| GET, POST | `/connect/userinfo` | Claims about the user, limited by the access token's scopes. |
| GET, POST | `/connect/logout` | RP-initiated logout. Asks the user to confirm, ends the session and its tokens, then redirects to a registered `post_logout_redirect_uri`. |
| POST | `/connect/revoke` | Revokes an access or refresh token (RFC 7009). |
| POST | `/connect/introspect` | Token status for confidential clients that presented, or are the audience of, the token (RFC 7662). |

Supported: `response_type=code` only, PKCE `S256` (required), grant types `authorization_code`, `refresh_token`,
`client_credentials`. Scopes: `openid`, `profile`, `email`, `roles`, `offline_access` (refresh tokens),
`reusableauth.api` (access to the management API), `permissions` (the user's permissions for the requesting
application), and the scopes of your own APIs configured under `OpenIddict:ApiScopes` (for example `sample-api` in
Development). A token issued with an API scope carries that API's audience in `aud`; see
[INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md#register-your-api).

### Authorization request

```http
GET /connect/authorize?client_id=sample-spa&response_type=code
    &redirect_uri=http%3A%2F%2Flocalhost%3A5173%2Fcallback
    &scope=openid%20profile%20email%20offline_access%20reusableauth.api
    &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
    &state=af0ifjsldkj&nonce=n-0S6_WzA2Mj
```

Success: `302` to `http://localhost:5173/callback?code=...&state=af0ifjsldkj&iss=https%3A%2F%2Flocalhost%3A7139%2F`.
Errors after the client and redirect URI are verified come back the same way (`?error=access_denied&state=...`);
`prompt=none` yields `login_required` or `consent_required`. An unknown client or unregistered redirect URI gets 400
and no redirect.

### Token request (code exchange)

```http
POST /connect/token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&client_id=sample-spa&code=...&redirect_uri=http%3A%2F%2Flocalhost%3A5173%2Fcallback
&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk
```

```json
{
  "access_token": "eyJhbGciOiJSUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 900,
  "scope": "openid profile email offline_access reusableauth.api",
  "id_token": "eyJhbGciOiJSUzI1NiIs...",
  "refresh_token": "eyJhbGciOiJSU0EtT0FF..."
}
```

Refresh: `grant_type=refresh_token&client_id=...&refresh_token=...` returns a new access token **and a new refresh
token**; the old one must not be used again (reuse revokes the whole chain). Client credentials:
`grant_type=client_credentials&client_id=...&client_secret=...&scope=reusableauth.api` (access token only).

Errors use the OAuth format with status 400 (401 for client authentication failures):

```json
{ "error": "invalid_grant", "error_description": "The specified refresh token is no longer valid." }
```

### Access token claims

`sub` (user id, or client id for client credentials), `sid` (session id), `aud` (`reusableauth-api` when the
`reusableauth.api` scope was granted), `client_id`, `scope`, `iss`, `exp`, `iat`, plus `name` / `given_name` /
`family_name` with `profile`, `email` / `email_verified` with `email`, `role` with `roles`, and `permission` with
`permissions`: the user's permissions of the client application the token was issued to (never another application's,
and never platform permissions). Like `role`, it is a string for one value and an array for several. Only the access
token carries it, and it is refreshed whenever the token is.
