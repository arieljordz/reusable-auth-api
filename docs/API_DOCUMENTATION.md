# API documentation

## Conventions

- Management APIs are versioned under `/api/v1`, with lowercase routes. Request and response bodies are JSON; enums are strings.
- OAuth 2.0 / OpenID Connect protocol endpoints (`/connect/*`, `/.well-known/openid-configuration`) arrive in Phase 4,
  are served by OpenIddict and follow the protocol specifications, not the envelope below.
- Swagger UI is available at `/swagger` in Development only. It runs on the same origin, so after calling
  `POST /api/v1/auth/login` from Swagger the session cookie authenticates the other calls.
- Every controller endpoint requires a signed-in session unless marked **anonymous** below.

## Authentication

Phase 3 authenticates with the identity provider's own session cookie, `__Host-ReusableAuth.Session`
(HttpOnly, Secure, SameSite=Lax), set by `POST /api/v1/auth/login`. Browsers send it automatically; non-browser
callers must keep and resend it. Bearer tokens for management APIs come with OpenIddict in Phase 4.

Client applications never send user passwords to obtain tokens (the password grant is deliberately not supported).
They use the Authorization Code + PKCE flow, which uses this session behind the scenes.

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

Rate limits are per client IP, fixed windows: **authentication** 10 requests/minute, **account-email** 5 requests per
15 minutes (configurable under `RateLimiting`). Verification and reset emails are additionally limited to one per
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
