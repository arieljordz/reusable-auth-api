# Security

**Status:** Phase 1 sets up the secure defaults below. Password, token, OAuth/OIDC and client security are
documented as they are built (Phases 2 to 7).

## In place

- **No secrets in source control.** `appsettings.json` has an empty connection string. Development uses LocalDB with
  Windows authentication. Other environments supply `ConnectionStrings__DefaultConnection` via environment variables,
  user secrets or a secret manager. The host refuses to start without it.
- **No internal details in responses.** Unhandled exceptions return a generic 500 message; the exception is only logged
  server-side with the request trace id.
- **Swagger is Development-only.** It is not mapped in other environments (covered by an integration test).
- **HTTPS** redirection everywhere, HSTS outside Development.
- **Sensitive EF Core logging** can only be enabled in Development.

## Password security

- Passwords are hashed by ASP.NET Core Identity (PBKDF2 with HMAC-SHA512, salted, 100,000 iterations). Plain-text
  passwords are never stored or logged.
- Default policy: at least 12 characters, 4 unique characters, with uppercase, lowercase, digit and symbol.
- Lockout is on for all new users: 5 failed attempts lock the account for 15 minutes.
- Emails must be unique (validated by Identity and enforced by a unique database index) and confirmed before sign-in.
- Accounts carry an administrative `Status` (`Active`, `Disabled`) separate from temporary lockout.

These values can be tightened through the `Identity` configuration section (it binds to ASP.NET Core
`IdentityOptions`, for example `Identity:Password:RequiredLength`). The API refuses to start if configuration makes
them weaker than the security floor: 8 characters with all four character classes, lockout enabled after at most
10 failures for at least 5 minutes, unique and confirmed email.

## To be documented

- Token management and signing keys (Phases 4 and 7)
- OAuth 2.0 / OpenID Connect configuration (Phase 4)
- Client security (Phase 6)
- Rate limiting, CORS, cookies, audit logging (Phase 7)
- Deployment security (Phase 8)
