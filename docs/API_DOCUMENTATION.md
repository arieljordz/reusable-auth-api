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
| GET | `/health` | anonymous | | 200 `Healthy` (plain text) |

"session" means a session cookie or a bearer access token (see [Authentication](#authentication)). With a bearer
token, `logout` ends the sign-in session the token belongs to, and with it every token of that session.

Rate limits are per client IP, fixed windows: **authentication** 10 requests/minute, **account-email** 5 requests per
15 minutes, **token** 60 requests/minute (configurable under `RateLimiting`). Verification and reset emails are additionally limited to one per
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
  "status": "Active", "roles": [ "User" ], "createdAtUtc": "...", "lastLoginAtUtc": "..." }, "errors": null }
```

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
`client_credentials`. Scopes: `openid`, `profile`, `email`, `roles`, `offline_access` (refresh tokens), and
`reusableauth.api` (access to the management API).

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
`family_name` with `profile`, `email` / `email_verified` with `email`, and `role` with `roles`.
