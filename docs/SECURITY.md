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

## Account flows

- **No account enumeration.** Register, resend-verification and forgot-password return the same 202 message whether or
  not the email exists. Registering an existing email sends the owner a notice instead of revealing it. The password
  policy is checked before the email lookup, so weak-password errors look the same for new and existing emails.
- **Login** returns one generic 401 for unknown email, wrong password and lockout. Unknown emails still cost a password
  hash verification, so timing does not reveal them. "Email not verified" and "account disabled" (403) are only
  disclosed after the correct password was given.
- **Lockout** counts wrong passwords on the login endpoint (5 failures, 15 minutes). A successful password reset clears it.
- **Public registration** always assigns the `User` role; extra fields such as `roles` are ignored.
- **Email verification tokens** live 24 hours and are rejected once the address is verified.
- **Password reset tokens** live 1 hour and are single-use: the reset rotates the security stamp, which invalidates
  every outstanding token. Reset emails are only sent to verified, active accounts.
- Tokens are Base64Url-encoded in email links, are never logged, and are only accepted in POST bodies.
- **Email cooldown:** at most one verification, one reset and one duplicate-registration email per account every
  2 minutes (`Account:EmailCooldown`), on top of IP rate limiting. The default cooldown store is in-memory and per
  instance; use a shared `IDistributedCache` (for example Redis) when running several instances.

## Sessions and cookies

- Signing in creates a `UserSessions` row and the cookie `__Host-ReusableAuth.Session`: HttpOnly, Secure, SameSite=Lax,
  Path=/, `__Host-` prefix (no Domain, so subdomains cannot read or overwrite it). Lax rather than Strict so the
  cookie is sent on the top-level redirect back to `/connect/authorize` in Phase 4.
- Lifetime is absolute: 12 hours, or 14 days with "remember me". The cookie is never extended.
- **Every request validates the cookie against its session row**, so logout, revocation, password change (other
  sessions) and password reset (all sessions) take effect immediately. A copied cookie stops working after logout
  (covered by an integration test).
- Users can list and revoke their own sessions. Another user's session id gets the same 404 as a missing one.
- Cookie authentication answers 401/403 instead of redirecting.
- **CSRF:** the cookie is explicitly SameSite=Lax, so browsers do not send it on cross-site POST or DELETE requests;
  every state-changing endpoint uses one of those methods. Endpoints with a body also only accept `application/json`,
  which cross-site HTML forms cannot send. No CORS origins are allowed yet. Antiforgery tokens for the hosted login
  page and the CORS allowlist are part of Phases 4 and 7.

## Rate limiting

Per-IP fixed windows (`RateLimiting` section): 10 requests/minute for register, login, verify-email, reset-password and
change-password; 5 per 15 minutes for the email-sending endpoints. Rejections return 429 with `Retry-After` and the
standard envelope. Behind a reverse proxy, configure forwarded headers (Phase 8) so limits apply to the real client IP.

## Email delivery

`Email:Provider` is `Smtp` by default (MailKit, STARTTLS on 587). SMTP credentials belong in user secrets, environment
variables (`Email__Smtp__Password`) or a secret manager. Development uses `PickupDirectory`, which writes `.eml` files
to `App_Data/emails` (gitignored) instead of sending anything.

## Data protection keys

Cookies and Identity tokens are protected with ASP.NET Core Data Protection (application name `ReusableAuth`). Keys
are currently stored in the default per-machine location. **Before running more than one instance, or in containers,
keys must be persisted to shared, protected storage** (Phase 7/8); otherwise sessions and emailed links break when a
request hits another instance or after a redeploy.

## To be documented

- Token management and signing keys (Phases 4 and 7)
- OAuth 2.0 / OpenID Connect configuration (Phase 4)
- Client security (Phase 6)
- Rate limiting, CORS, cookies, audit logging (Phase 7)
- Deployment security (Phase 8)
