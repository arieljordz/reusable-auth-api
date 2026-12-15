# Security

**Status:** covers Phases 1 to 8 (foundation, passwords, account flows and sessions, OAuth 2.0 / OpenID Connect,
roles and permissions, client management, security and auditing, deployment).

## In place

- **No secrets in source control.** `appsettings.json` has an empty connection string. Development uses a local SQL Server with
  Windows authentication. Other environments supply `ConnectionStrings__DefaultConnection` via environment variables,
  user secrets or a secret manager. The host refuses to start without it.
- **No internal details in responses.** Unhandled exceptions return a generic 500 message; the exception is only logged
  server-side with the request trace id.
- **Swagger is Development-only.** It is not mapped in other environments (covered by an integration test).
- **HTTPS** redirection everywhere except the `/health` probes (which orchestrators call over plain HTTP inside the
  network), HSTS outside Development. OpenIddict additionally refuses protocol requests that are not HTTPS.
- **Sensitive EF Core logging** can only be enabled in Development.
- **Browser hardening headers** on every response: `X-Frame-Options: DENY` and CSP `frame-ancestors 'none'` (the
  login and consent pages cannot be framed for clickjacking), `Referrer-Policy: no-referrer` (URLs carrying
  authorization codes never leak through `Referer`), `X-Content-Type-Options: nosniff`, and a Content-Security-Policy
  that allows no scripts and nothing from other origins (Swagger UI, Development only, is exempt). Responses get
  `Cache-Control: no-store` unless an endpoint sets its own caching.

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
  cookie is sent when a client application navigates the browser to `/connect/authorize`.
- Lifetime is absolute: 12 hours, or 14 days with "remember me". The cookie is never extended.
- **Every request validates the cookie against its session row**, so logout, revocation, password change (other
  sessions) and password reset (all sessions) take effect immediately. A copied cookie stops working after logout
  (covered by an integration test).
- Users can list and revoke their own sessions. Another user's session id gets the same 404 as a missing one.
- Cookie authentication answers 401/403 instead of redirecting.
- **CSRF:** the cookie is explicitly SameSite=Lax, so browsers do not send it on cross-site POST or DELETE requests;
  every state-changing endpoint uses one of those methods. JSON endpoints with a body also only accept
  `application/json`, which cross-site HTML forms cannot send. The HTML forms (login, consent, logout) carry
  antiforgery tokens (cookie `__Host-ReusableAuth.Antiforgery`, SameSite=Strict); requests without them get 400.
- **Hosted pages** (login, consent, logout confirmation) send `X-Frame-Options: DENY`, a CSP with
  `frame-ancestors 'none'` (no clickjacking), `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
  The login page only follows local return URLs, so it cannot be used as an open redirect.

## OAuth 2.0 / OpenID Connect

OpenIddict 7 is the authorization server. Only these flows are enabled:

| Flow | For | Notes |
|---|---|---|
| Authorization Code + PKCE | SPAs, mobile, server-rendered apps | PKCE is required for every client, `S256` only (`plain` is disabled). |
| Refresh Token | Clients with the `offline_access` scope | Rotated on every use; see reuse detection below. |
| Client Credentials | Confidential server-to-server clients | No user, no refresh token, no ID token. |

Implicit, hybrid and the password (ROPC) grant are not enabled, and integration tests check that they are refused.
`POST /api/v1/auth/login` never returns tokens.

**Clients and redirects**

- Redirect and post-logout URIs must match exactly; OpenIddict compares them as registered. Registration accepts only
  HTTPS URIs, HTTP on loopback (native apps, RFC 8252), or private-use schemes in reverse-domain form
  (`com.example.app:/callback`). Wildcards, fragments and embedded credentials are rejected, at startup for
  configured clients and with a 400 by the client management API (the same rules, `OidcClientRules`).
- An unknown client or unregistered redirect URI gets a 400 page and is **never redirected to**. Other errors found
  before the redirect URI is verified (missing PKCE, disallowed scope) are also answered with 400 instead of a redirect.
- Public clients cannot have a secret or use client credentials. Configured confidential secrets must be at least
  32 characters and come from secrets or environment variables (`OpenIddict__Clients__<id>__ClientSecret`). Secrets of
  clients registered through the API are generated by the server (256 random bits), returned once and never again.
  All secrets are stored hashed by OpenIddict.
- Each client is limited to the endpoints, grant types and scopes it is registered for; a code or refresh token issued
  to one client cannot be redeemed by another.
- **Consent:** `Explicit` clients show a consent page once per scope set (remembered as a permanent authorization,
  asked again with `prompt=consent`); `Implicit` skips it (first-party apps only); `External` only admits users an
  administrator has authorized. `prompt=none` returns `login_required` / `consent_required` instead of showing a page.
  `prompt=login` and `max_age` force a fresh sign-in.

**Tokens**

| Token | Lifetime (default) | Format |
|---|---|---|
| Authorization code | 5 minutes, single use | Encrypted, readable only by the server |
| Access token | 15 minutes | Signed JWT (RS256), not encrypted, so any resource server can validate it from the JWKS |
| ID token | 15 minutes | Signed JWT (RS256) |
| Refresh token | 14 days at most, and never beyond the sign-in session | Encrypted, rotated on use |

- **Refresh token rotation and reuse detection:** every refresh returns a new refresh token and marks the old one used.
  Presenting a used refresh token again (or a used authorization code) is treated as theft: OpenIddict revokes every
  token of that sign-in's authorization, including the legitimate holder's newest ones. The reuse leeway is 0 by
  default (`OpenIddict:Server:RefreshTokenReuseLeeway`, at most 1 minute, for clients that refresh concurrently).
- **Tokens are bound to the sign-in session.** User tokens carry the session id (`sid`). Once the session is logged out,
  revoked, expired or ended by a password change or reset, its authorization codes and refresh tokens are refused at
  `/connect/token`, and its access tokens are refused by the management API, userinfo and introspection, immediately.
  External resource servers that validate JWTs locally accept an access token until it expires (15 minutes); those
  that need immediate revocation should use introspection.
- `/connect/revoke` revokes access and refresh tokens; the management API checks the token's database entry on every
  request, so a revoked access token stops working at once.
- Claims follow least privilege: `sub` and `sid` always; name, email and roles only when the `profile`, `email` or
  `roles` scope was granted. Roles are platform-wide, so a client only receives them with the `roles` scope.
- On refresh, claims are rebuilt from the current account, so role or profile changes apply within one access token
  lifetime. A disabled or unverified account cannot refresh.
- The management API only accepts access tokens whose audience is `reusableauth-api` (scope `reusableauth.api`), and
  validates issuer, signature (RS256 only), lifetime and audience. Client credentials tokens identify a client, not a
  user, so user endpoints such as `/api/v1/users/me` answer 401 to them.
- Your own APIs get their own audience: each scope under `OpenIddict:ApiScopes` maps to an audience, and a token carries
  only the audiences of the scopes it was issued for. A token for one API is therefore rejected by every other API that
  validates its audience, the management API included. Clients can only be registered with scopes that exist.
- Introspection is limited to confidential clients, which only learn about tokens they presented or are the audience
  of; anything else is reported as `active: false`.

**Signing and encryption keys**

- `OpenIddict:Server:KeySource` is `Certificates` outside Development, and the API refuses to start otherwise.
  Development generates self-signed RSA certificates once into `App_Data/keys` (gitignored); tests use in-memory keys.
- Configure `SigningCertificates` and `EncryptionCertificates` with PFX files (`Path`, `Password` from secrets) or
  certificate store thumbprints. Each needs an RSA private key. At least one of each must be valid now, or the API
  refuses to start.
- Expired certificates are skipped with a startup warning, so an old certificate left in configuration does not take
  the server down. A certificate within 30 days of expiry is reported at every start.
- **Rotation, without downtime:**
  1. Add the next signing certificate next to the current one, with a `NotBefore` a few days ahead. It is published in
     `/.well-known/jwks` at once, but a certificate that is not valid yet is never used to sign, so resource servers
     and client libraries pick up the new key before any token is signed with it.
  2. From its `NotBefore`, OpenIddict signs with the valid certificate that expires last, so the new one takes over.
  3. Remove the old certificate once the longest token lifetime (refresh tokens: 14 days by default) has passed, and
     before it expires.

  Rotate encryption certificates the same way, keeping the old one until the refresh tokens it encrypted have expired.
  An integration test checks that a not-yet-valid key is published but not used, and that an expired one is dropped.
- Set `OpenIddict:Server:Issuer` to the public HTTPS URL in production. Without it the issuer is taken from each
  request's host, which is wrong behind a proxy or with several host names.
- The server only accepts HTTPS. Behind a TLS-terminating proxy, enable `ReverseProxy` so the original HTTPS scheme is
  honoured (see [Deployment security](#deployment-security)).

**CORS**

Browser apps on other origins may only call the protocol endpoints (`/connect/*`, `/.well-known/*`), and only from
origins listed in `Cors:AllowedOrigins` or taken from the HTTPS (or loopback HTTP) redirect URIs of **active public
clients**: exact origins, no wildcards, no credentials. Registering a browser client therefore opens the token
endpoint to its origin, and disabling or deleting it closes it again (within a minute on other API instances). The
management API sends no CORS headers.

## Roles and permissions

- **Permissions, not roles, guard endpoints.** Every management endpoint beyond the user's own account names a platform
  permission (`Users.View`, `Roles.Assign`, ...). A unit test fails if a controller uses a policy name that is not a
  defined permission, or if a role or permission endpoint has no permission at all.
- **Checked on the backend, from the database, on every request.** Permissions are never read from cookies, token
  claims or anything the client sends. Revoking a role or permission takes effect on the next request, including for
  access tokens that have not expired (covered by an integration test). Accounts that are disabled or unverified hold
  no permissions, whatever their roles.
- **SuperAdmin** holds every platform permission implicitly, but no application permission: being a platform
  administrator does not grant anything inside client applications.
- **No privilege escalation:**
  - only a SuperAdmin can add or remove SuperAdmin and Admin members, change those two roles, or change the roles or
    direct permissions of an account holding one of them (even a disabled one);
  - platform permissions can only be granted or revoked, directly or through role membership, by someone who holds
    them; a user with `Roles.Assign` alone cannot put themselves or anyone else in a role that carries more;
  - the last SuperAdmin cannot be removed (checked atomically).
- **Treat `Roles.Assign`, `Permissions.Assign` and `Permissions.Create` as administrator powers.** The escalation rule
  covers platform permissions only, so their holders can grant any application permission, to anyone including
  themselves.
- **System roles** cannot be renamed or deleted; roles with members cannot be deleted; platform permissions cannot be
  created, renamed or deleted at runtime.
- **First administrator:** `Bootstrap:SuperAdminEmail` promotes an existing, verified, active account, and only while
  no SuperAdmin exists. No password is ever placed in configuration. Remove the setting once it has run.
- **Application permissions in tokens** (`permissions` scope) are limited to the requesting client's own permissions,
  go only into the access token, and are rebuilt on refresh, so they are at most one access token lifetime (15 minutes)
  stale. Client applications must still authorize on their backend, from the validated token.
- Role, permission and membership changes, and refused escalation attempts, are recorded in the audit log with the
  acting user (see [Audit logging and monitoring](#audit-logging-and-monitoring)).

## Client management

- **An administrator power.** A client decides where users are sent after sign-in, and an `Implicit` client gets user
  tokens without a consent screen. Grant `Clients.Create` and `Clients.Update` only to trusted administrators (the
  Admin role has them).
- **Secrets** are generated by the server, never chosen by the caller, returned only in the create or rotate response
  (with `Cache-Control: no-store`) and stored hashed. Rotation invalidates the old secret at once. Clients never see
  each other's secrets, and no endpoint returns a stored secret.
- **Disabling** a client blocks the authorization, token and introspection endpoints for it and revokes all its tokens
  and authorizations, so the management API and userinfo refuse its access tokens immediately. Resource servers that
  validate JWTs offline accept them until they expire (15 minutes by default), as with every revocation.
- **Reducing a client's access** (removing a grant type or scope) revokes its tokens, so tokens issued under the old
  registration do not outlive it. Rotating the secret does not revoke tokens; disable the client for that.
- **Deleting** a client removes its tokens, authorizations and application permissions in one transaction.
- **Configured clients** (`OpenIddict:Clients`) are read-only through the API, so the API cannot silently diverge from
  configuration that the next restart would re-apply.
- Client changes are recorded in the audit log with the acting user. The audit log never contains secrets.

## Rate limiting

Per-IP fixed windows (`RateLimiting` section): 10 requests/minute for register, login (JSON and hosted page),
verify-email, reset-password and change-password; 5 per 15 minutes for the email-sending endpoints; 60 per minute for
`/connect/token`. A global limit of 300 requests per minute per IP applies to every request on top of these (`/health`
excluded), which covers the management API and the revocation, introspection, userinfo and discovery endpoints.
Rejections return 429 with `Retry-After` and the standard envelope. Behind a reverse proxy, enable `ReverseProxy`
(see [Deployment security](#deployment-security)) so limits apply to the real client IP.

## Audit logging and monitoring

Security events are stored in the `AuditLogs` table and also written to the application log (Serilog). Every entry
has the event type, UTC time, outcome, the account concerned, the acting user, the client, the IP address and user
agent, the target (role, permission, client, session or endpoint) and a few non-sensitive details.

| Area | Events |
|---|---|
| Sign-in and account | `auth.login_succeeded`, `auth.login_failed` (reason: `invalid_credentials`, `unknown_account`, `locked_out`, `email_not_verified`, `account_disabled`, ...), `auth.account_locked_out`, `auth.logout`, `auth.registered`, `auth.email_verified`, `auth.password_reset_requested`, `auth.password_reset`, `auth.password_changed`, `auth.session_revoked` |
| OpenID Connect | `oidc.client_sign_in`, `oidc.consent_granted`, `oidc.consent_denied`, `oidc.client_credentials_issued`, `oidc.token_reuse` (a refresh token or code was replayed; the chain is revoked) |
| Authorization | `authz.access_denied` (an authenticated caller lacked an endpoint's permission), `authz.escalation_denied` (an administrator tried to act beyond their own authority) |
| Administration | `role.*`, `permission.*`, `client.*`, `admin.superadmin_bootstrapped` |

- **What is never recorded:** passwords, tokens, client secrets, reset or verification links, and the email typed into
  a failed login for an unknown account (it may be a mistyped password). Failed logins against a real account record
  its id, not the address.
- **Responses do not change.** A lockout is visible only in the audit log; the caller still gets the generic
  invalid-credentials message, so the log adds no account enumeration.
- **Alerting:** `auth.account_locked_out`, `oidc.token_reuse`, `authz.access_denied`, `authz.escalation_denied` and
  every failed event are written to the application log at Warning level, so log tooling can alert on them (for
  example on any `oidc.token_reuse`, or on bursts of `auth.login_failed` from one IP address).
- **Reading:** `GET /api/v1/audit-logs` needs `AuditLogs.View` (Admin has it). Entries hold IP addresses and user
  agents, which are personal data: grant it sparingly.
- **Reliability:** an audit write never fails the user's operation. If the database write fails, the event is still
  in the application log, with the error.
- **Retention:** the maintenance job (hourly, `Maintenance` section) deletes audit events older than
  `AuditLogRetention` (365 days by default) and sessions that ended more than `EndedSessionRetention` ago (30 days). It
  also prunes OpenIddict tokens and authorizations older than the refresh token lifetime plus one day, so a redeemed
  refresh token stays on record as long as it could be replayed and reuse detection keeps working.

## Email delivery

`Email:Provider` is `Smtp` by default (MailKit, STARTTLS on 587). SMTP credentials belong in user secrets, environment
variables (`Email__Smtp__Password`) or a secret manager. Development uses `PickupDirectory`, which writes `.eml` files
to `App_Data/emails` (gitignored) instead of sending anything.

## Data protection keys

The session and antiforgery cookies, and the email verification and password reset links, are protected with ASP.NET
Core Data Protection (application name `ReusableAuth`).

- **Shared storage:** keys are stored in the `DataProtectionKeys` table, so every instance uses the same keys and
  they survive restarts and redeployments. A new key is created every `DataProtection:KeyLifetime` (90 days); older
  keys keep decrypting what they protected.
- **Encrypted at rest:** outside Development, `DataProtection:Certificate` (a PFX `Path` with its `Password` from
  secrets, or a store `Thumbprint`) is required, and the API refuses to start without it. Keys are encrypted with it
  before they are written, so a database dump does not expose them. Development stores them unencrypted and logs a
  warning.
- **Rotating the certificate:** set the new one as `DataProtection:Certificate` and move the old one to
  `DataProtection:PreviousCertificates`. Keep it there until every key it encrypted has expired (the key lifetime plus
  the longest-lived protected data, such as a 14-day persistent session cookie).
- Moving to database storage invalidates cookies and links protected with keys from the previous per-machine
  location: users signed in before the upgrade sign in again once.

## Known gaps

- The hosted login page has no registration or forgot-password links yet; those flows exist only as JSON endpoints.
- Logout always asks for confirmation, even with a valid `id_token_hint`.
- No back-channel or front-channel logout notifications to client applications.
- No endpoints yet to disable or lock accounts (`PUT /api/v1/users/{id}/status`) or update profiles
  (`PUT /api/v1/users/me`).
- No hosted pages for the links in verification and password reset emails (`Account:EmailVerificationUrl`,
  `Account:PasswordResetUrl`): a front end must provide them and call `/api/v1/auth/verify-email` and
  `/api/v1/auth/reset-password`. The Development defaults point at paths ReusableAuth does not serve.
- Resource servers that validate access tokens locally (the usual case, and what the samples do) accept a token until
  it expires, up to 15 minutes after logout or revocation; refresh tokens stop working at once. APIs that need
  immediate revocation call `/connect/introspect`.
- The audit log is append-only by design (no endpoint changes or deletes entries; only retention removes them), but it
  is not tamper-evident: anyone with write access to the database can alter it. Ship the application log to a
  separate store if you need an independent record.
- Each audit event is one extra database insert on the request path.

## Deployment security

How to deploy is in [README.md](../README.md#production-deployment); these are the security properties to keep.

- **Reverse proxy trust.** By default the API trusts no forwarding headers: the client IP and scheme are those of the
  TCP connection. With `ReverseProxy:Enabled`, `X-Forwarded-For` and `X-Forwarded-Proto` are applied only when the
  connection comes from an address in `KnownProxies` or a network in `KnownNetworks` (at least one is required, and
  invalid entries stop startup); headers from anyone else are ignored, so a client cannot fake its IP (to dodge rate
  limits or pollute the audit log) or claim HTTPS. `ForwardLimit` (default 1) is the number of proxies to unwind. The
  proxy must replace client-supplied `X-Forwarded-*` headers. Integration tests cover a trusted proxy, an untrusted
  sender and TLS termination.
- **Container image.** Multi-stage build on the official .NET 10 images; the runtime image holds only the published
  application, runs as the non-root `app` user, and listens on HTTP 8080 inside the container network. `.dockerignore`
  keeps `.env` files, certificates, keys, `App_Data` and user secrets out of the build context, so they cannot end up in
  an image layer. Rebuild regularly to pick up base image security patches.
- **Secrets.** Nothing secret is in the image, `appsettings*.json` or `docker-compose.yml`: the compose file reads
  passwords from a git-ignored `.env`, and certificates are mounted read-only from the git-ignored `docker/certs`. In
  production use the platform's secret store. `docker/generate-certificates.ps1` creates self-signed certificates for
  local use only.
- **Network exposure.** Expose only the HTTPS port (or the proxy). In the compose setup, SQL Server and Mailpit listen
  on `127.0.0.1` only. Health endpoints are anonymous and return only `Healthy` or `Unhealthy`, never details.
- **Database account.** The API needs read and write access to its own database only; migrations need DDL rights and
  should run with a separate login during deployment, not at application startup.
- **Logging.** OpenIddict's per-request logs are at Warning outside Development, so token responses and protocol
  parameters are not logged routinely.
