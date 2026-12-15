# Architecture

ReusableAuth is a standalone Identity Provider. Client applications authenticate users and machines through
OAuth 2.0 / OpenID Connect (served by OpenIddict), and administrators manage users, roles, permissions and clients
through versioned REST management APIs under `/api/v1`.

## Clean Architecture layers

```text
            ┌──────────────────────────┐
            │     ReusableAuth.API     │  HTTP: controllers, middleware, Swagger, host setup
            └──────┬────────────┬──────┘
                   │            │ (composition root only)
                   ▼            ▼
┌──────────────────────────┐  ┌─────────────────────────────────┐
│ ReusableAuth.Application │◄─┤   ReusableAuth.Infrastructure   │
│ use cases, interfaces    │  │ EF Core, Identity, OpenIddict,  │
└────────────┬─────────────┘  │ email, security                 │
             │                └─────────────────────────────────┘
             ▼
┌──────────────────────────┐
│   ReusableAuth.Domain    │  entities, enums, constants (no dependencies)
└──────────────────────────┘
```

| Layer | Depends on | Must not contain |
|---|---|---|
| Domain | nothing | EF Core, ASP.NET Core, infrastructure types |
| Application | Domain, FluentValidation, Mapster, DI abstractions | EF Core, ASP.NET Core, concrete infrastructure |
| Infrastructure | Application, Domain, EF Core, ASP.NET Core shared framework | HTTP endpoints |
| API | Application, Infrastructure | business logic, direct database access |

The API references Infrastructure only to call `AddInfrastructure()` at startup. Controllers depend on `ISender`, never on
`DbContext` or Infrastructure services.

Each layer registers its own services:

```csharp
builder.Services
    .AddApplication()      // dispatcher, handlers, pipeline behaviors, validators, Mapster config
    .AddInfrastructure()   // DbContext, options; later Identity, OpenIddict, email
    .AddApiServices();     // controllers, error handling, health checks, Swagger
```

## Identity placement

`ApplicationUser` and `ApplicationRole` derive from ASP.NET Core Identity types, so they live in
`Infrastructure/Identity`, not in Domain. Domain keeps the framework-free pieces they use: `SystemRoles`,
`AccountStatus` and `IAuditableEntity`. Application code will reach users and roles through interfaces defined in
Application and implemented in Infrastructure (from Phase 3), and will always return DTOs, never Identity entities.

Identity is registered with `AddIdentityCore`; the API host adds the authentication schemes (session cookie, and
OpenIddict validation for bearer tokens).

## CQRS request pipeline

Use cases are commands (`ICommand<T>`, change state) or queries (`IQuery<T>`, read only), each with one handler.
Controllers send them through `ISender`:

```text
Controller ──Send(request)──► ISender ──► ValidationBehavior ──► [future behaviors] ──► Handler
```

- **Dispatcher:** a small in-house implementation (`Application/Common/Messaging/Sender.cs`, ~70 lines) instead of MediatR,
  which needs a commercial licence from v13. It resolves exactly one `IRequestHandler<TRequest,TResponse>` and wraps it
  in every registered `IPipelineBehavior<TRequest,TResponse>`, outermost first in registration order.
- **Handler registration:** `AddRequestHandlers(assembly)` registers every concrete handler in the Application assembly as scoped.
- **Validation:** `ValidationBehavior` runs all FluentValidation validators for the request. Failures throw
  `ValidationException` and the handler never runs.

## Error handling and response contract

Every management endpoint returns the same envelope:

```json
{ "success": false, "message": "Validation failed.", "data": null,
  "errors": [ { "field": "email", "message": "A valid email address is required." } ] }
```

| Source | Status | Mechanism |
|---|---|---|
| `ValidationException` (FluentValidation) | 400 | `GlobalExceptionHandler` |
| Model binding failure (bad JSON, wrong types) | 400 | `ApiBehaviorOptions.InvalidModelStateResponseFactory` |
| `ForbiddenAccessException` | 403 | `GlobalExceptionHandler` |
| `NotFoundException` | 404 | `GlobalExceptionHandler` |
| `ConflictException` | 409 | `GlobalExceptionHandler` |
| Any other exception | 500, generic message | `GlobalExceptionHandler`; details only in the server log |
| Empty 4xx/5xx (unknown route, 401/403 from authorization) | as set | `UseStatusCodePages` writes the envelope |

Application exception messages are returned to clients, so they must never contain sensitive data.

## Configuration

Settings use strongly typed options validated at startup (`ValidateOnStart`). A missing connection string stops the
host at boot instead of failing on the first request. Secrets come from user secrets, environment variables or a
secret manager, never from committed files.

## Authentication flow

ReusableAuth signs users in to **itself** with a cookie session. Client applications then get tokens through
OpenID Connect, which reuses that session. Login never returns tokens: the password grant is not supported.

```text
Browser ──POST /api/v1/auth/login──► AuthController ──► LoginCommand ──► LoginCommandHandler
                                                                          │ IIdentityService.CheckCredentialsAsync (lockout)
                                                                          │ email verified? account active?
                                                                          │ ISessionRepository.AddAsync(UserSession)
                                                                          └ IAuthenticationCookieService.SignInAsync
◄── 200 + Set-Cookie: __Host-ReusableAuth.Session (claims: user id, roles, sid = session id)

Browser ──GET /api/v1/users/me (cookie)──► cookie handler
                                           └ SessionValidatingCookieEvents: session row exists, belongs to user,
                                             not revoked, not expired → continue (else 401 and cookie cleared)
```

### OpenID Connect (Authorization Code + PKCE)

```text
Client app ──302──► GET /connect/authorize?client_id&redirect_uri&scope&code_challenge&state&nonce
                     │ OpenIddict validates client, exact redirect URI, scopes, PKCE (before any controller code)
                     │ AuthorizationController: session cookie valid? (same per-request session check)
                     ├─ no  ──302──► /account/login (hosted page, antiforgery) ── LoginCommand ── session + cookie
                     │               └─302──► back to /connect/authorize
                     ├─ Explicit client, no stored consent ──► consent page ──POST Accept──► permanent authorization
                     └─ OidcAuthorizationService builds the principal (sub, sid, auth_time, scoped claims)
                        ──► SignIn ──302──► redirect_uri?code&state&iss

Client app ──POST /connect/token (code + code_verifier)──► OpenIddict validates code, PKCE, client
                     │ RejectEndedSessionServerTokens: is the token's session (sid) still active?
                     └ OidcAuthorizationService.ExchangeAsync: account still usable, claims refreshed
◄── access token (JWT, RS256, aud reusableauth-api when that scope is granted), ID token, refresh token

Client app ──GET /api/v1/users/me, Authorization: Bearer──► CookieOrBearer policy scheme → OpenIddict validation
                     │ signature, issuer, audience, lifetime; token and authorization entries not revoked
                     └ RejectEndedSessionAccessTokens: session still active
```

Refresh tokens rotate on every use; replaying a used one revokes the whole chain. Every user token carries the session
id, so logout, session revocation and password changes end the tokens with the session (see SECURITY.md).

**Layering of the protocol endpoints.** The OIDC endpoints are framework adapters, not use cases: OpenIddict does the
protocol work in the authentication middleware and hands the remaining decisions to `AuthorizationController` (API).
The controller only handles HTTP (redirects, views, sign-in results); the decisions (account checks, consent, claims
and destinations) live in `Infrastructure/OpenIddict/OidcAuthorizationService`, next to the OpenIddict managers they
need. The hosted login page reuses the Application `LoginCommand`, and logout reuses `LogoutCommand`, so lockout,
verification and session rules stay in one place.

Where each piece lives:

| Concern | Layer |
|---|---|
| Use cases (register, login, verify, reset, change password, sessions) | Application `Features/Authentication`, `Features/Sessions`, `Features/Users` |
| Abstractions: `IIdentityService`, `ISessionRepository`, `IAuthenticationCookieService`, `IEmailSender`, `IRequestContext`, `IActionThrottle` | Application `Common/Interfaces` |
| `UserSession` entity and rules (expiry, revocation, activity) | Domain |
| Identity (`UserManager`, `SignInManager`), token providers, EF repository, email senders | Infrastructure |
| OpenIddict server and validation setup, keys, client registration rules and seeding, session-bound token handlers, `OidcAuthorizationService` | Infrastructure `OpenIddict/` |
| Cookie-or-bearer scheme, per-request session validation, rate limiting, CORS for protocol endpoints, `IRequestContext` | API |
| Protocol endpoints and hosted pages (`AuthorizationController`, `AccountController`, Razor views) | API `Controllers/Oidc`, `Views/` |

## Authorization

Every controller endpoint requires an authenticated caller by default (`MapControllers().RequireAuthorization()`);
anonymous endpoints opt out with `[AllowAnonymous]`. The default scheme `CookieOrBearer` authenticates with the bearer
token when an `Authorization: Bearer` header is present, otherwise with the session cookie.

### Permissions, not roles, guard endpoints

Endpoints name a permission: `[Authorize(Policy = PlatformPermissions.RolesView)]`. Roles are only a way to hand out
permissions, so nothing checks role names directly.

```text
Request ──► authentication (cookie or bearer) ──► authorization
                                                   │ PermissionPolicyProvider: "Roles.View" → policy
                                                   │   { authenticated user, PermissionRequirement("Roles.View") }
                                                   │ PermissionAuthorizationHandler
                                                   │   user id from the principal (cookie: NameIdentifier, token: sub)
                                                   │   IPermissionService.GetAuthorityAsync(userId)  ← database, cached per request
                                                   └   held? → handler   not held → 403   anonymous → 401
Handler ──► AdministrationGuard: may the caller do this to *this* role / user / permission? (403 with the reason)
```

- **Platform permissions** (`Domain/Constants/PlatformPermissions`) guard this API. They are constants, seeded by
  migration, and double as policy names, so a misspelt policy fails instead of silently allowing access (a unit test
  checks every policy on every controller).
- **Application permissions** are rows with a `ClientId`. ReusableAuth never checks them; it puts the user's
  permissions of the requesting client into its access tokens (`permissions` scope), and the client application
  enforces them in its own business logic.
- **Effective permissions** = permissions of the user's roles ∪ direct user permissions. An active SuperAdmin holds
  every platform permission implicitly (no rows), but no application permission. Accounts that are not active and
  verified hold nothing.
- **Freshness.** Platform permissions are read from the database on each request, never from token or cookie claims,
  so revoking a role or permission takes effect on the next request even for a 15-minute access token. Application
  permissions in tokens are as fresh as the token (rebuilt on every refresh).
- **No escalation.** The endpoint permission decides who may use an operation; `AdministrationRules` (Application,
  pure functions) decide on what: administrative roles and administrators are SuperAdmin-only, and nobody can grant or
  revoke platform permissions they do not hold. The last SuperAdmin cannot be removed (checked atomically in a
  serializable transaction).
- **First administrator.** `Bootstrap:SuperAdminEmail` makes an existing, verified account SuperAdmin at startup,
  only while there is none (`Infrastructure/Identity/SuperAdminBootstrapper`).

| Concern | Layer |
|---|---|
| `Permission`, `RolePermission`, `UserPermission`, `PlatformPermissions` | Domain |
| Role, permission and user-admin use cases, validators, `AdministrationRules` / `AdministrationGuard` | Application `Features/Roles`, `Features/Permissions`, `Features/Users`, `Common/Authorization` |
| `IPermissionService`, `IRoleService`, `IPermissionRepository`, `IClientDirectory` | Application `Common/Interfaces` |
| `PermissionService` (effective permissions), `RoleService` (Identity `RoleManager`), `PermissionRepository`, seeding | Infrastructure |
| `PermissionPolicyProvider`, `PermissionAuthorizationHandler`, controllers | API `Authorization/`, `Controllers/` |

## Client applications

OpenIddict's application store is the only registry of clients; there is no parallel clients table. Clients come from
two places, kept apart by a `managed_by` marker in the application's `Properties`:

- **Configuration** (`OpenIddict:Clients`): created or updated at every startup by `OpenIddictSeeder`, read-only
  through the API. A client removed from configuration is kept (with its users' consents and permissions) and handed
  over to the API.
- **The client management API** (`/api/v1/clients`): `Features/Clients` (Application) validates the request shape,
  then asks `IClientService` to check it against the same `OidcClientRules` used for configuration, so both paths
  enforce identical rules. `ClientService` (Infrastructure) goes through `IOpenIddictApplicationManager` for every
  change, which hashes secrets and keeps OpenIddict's cache current.

```text
POST /api/v1/clients ─► CreateClientCommand ─► validator (shape) ─► IClientService.Validate (OidcClientRules, per field)
                                                                  ─► ClientService.CreateAsync ─► OpenIddict manager
/connect/authorize, /connect/token, /connect/introspect
    ─► OpenIddict validation ─► RejectDisabledClients (status in Properties) ─► reject or continue
Browser preflight to /connect/* ─► ProtocolCorsPolicyProvider: Cors:AllowedOrigins ∪ origins of active public clients
```

| Concern | Layer |
|---|---|
| `ClientType`, `ClientConsentType`, `ClientGrantType`, `ClientStatus`, `ClientManagedBy` | Domain `Enums` |
| Client use cases, validators, "configuration-managed clients are read-only" | Application `Features/Clients` |
| `IClientService`, `IClientDirectory` | Application `Common/Interfaces` |
| `ClientService`, `ClientProperties`, `ClientDirectory` (origins cache), `RejectDisabledClients`, `OidcClientRules` | Infrastructure `OpenIddict/` |
| `ClientsController`, `ProtocolCorsPolicyProvider` | API |

## Auditing and security hardening

Security events go through one abstraction, `IAuditLog` (Application). Use cases record an `AuditEntry` after the
outcome is known: event type, outcome, the account concerned, client, target and a few non-sensitive details. The
writer adds the acting user, IP address and user agent from `IRequestContext`. Events that happen outside a use case
are recorded where they occur:

- Use cases: login, password, session, role, permission and client commands.
- `AdministrationGuard`: refused escalation attempts.
- `OidcAuthorizationService`: client sign-in, consent, client credentials.
- `TokenReuseAuditHandler`: an OpenIddict handler that runs just before `ValidateTokenEntry`.
- `AuditingAuthorizationResultHandler`: 403 responses from a permission policy.

`AuditLogWriter` sends every event to Serilog and to the `AuditLogs` table. `GET /api/v1/audit-logs` reads them through
`ListAuditLogsQuery` and `IAuditLogReader` (paged, newest first).

The writer saves each event through its own `DbContext`, so an audit insert never flushes, or is lost with, the use
case's unsaved changes, and a failed insert is logged instead of failing the request.

`MaintenanceService` (a hosted service) runs `MaintenanceRunner` hourly. It prunes OpenIddict tokens and
authorizations, ended sessions and audit events past their retention, with set-based deletes that are safe to run from
several instances at once.

Key material:

- **Token signing and encryption:** X.509 certificates loaded by `ConfigureOpenIddictServerOptions` through
  `CertificateLoader`. Expired ones are skipped, upcoming ones are published early for rotation, and at least one must
  be valid now.
- **Data protection keys:** stored in `ApplicationDbContext` (`IDataProtectionKeyContext`) and encrypted with
  `DataProtection:Certificate`. `CertificateKeyEncryptor` uses ASP.NET Core's certificate encryptor, and
  `CertificateKeyDecryptor` decrypts with the current certificate or one in `PreviousCertificates`.

| Concern | Layer |
|---|---|
| `AuditLog` entity, `AuditEvents` and `AuditTargets` constants | Domain |
| `IAuditLog`, `AuditEntry`, `IAuditLogReader`; audit calls in use cases and `AdministrationGuard`; `ListAuditLogsQuery` | Application |
| `AuditLogWriter`, `AuditLogReader`, `TokenReuseAuditHandler`, `MaintenanceService`, certificate and data protection setup | Infrastructure `Services/`, `Repositories/`, `OpenIddict/`, `Security/` |
| `AuditLogsController`, `AuditingAuthorizationResultHandler`, `SecurityHeadersMiddleware`, global rate limiter | API |

## Deployment

```text
 Browser / mobile app ──HTTPS──┐                         ┌── Your APIs (resource servers)
 Server-side app ──────HTTPS───┤                         │   validate JWTs locally with the JWKS,
                               ▼                         │   check issuer, audience, RS256, lifetime
                  Reverse proxy / load balancer          │
                  (TLS termination, X-Forwarded-*)       │
                               │ HTTP 8080               │
                               ▼                         │
                  ReusableAuth containers (n ≥ 1) ── discovery + JWKS ──┘
                  stateless, non-root, /health/live, /health/ready
                               │
                               ▼
                  SQL Server: users, roles, permissions, OpenIddict tokens and
                  authorizations, sessions, audit log, data protection keys
```

Every instance reads all shared state from the database, so instances are interchangeable and need no sticky
sessions: data protection keys (cookies, email tokens) are in the database, token signing certificates are the same
files or store entries on every node, and the maintenance job is safe to run on several nodes (its deletes are
idempotent).

- **Forwarded headers** (`ReverseProxyExtensions`, API layer) run first in the pipeline, before anything that reads the
  client IP or scheme: rate limiting, the audit log (`RequestContext`), HTTPS redirection and OpenIddict. Only proxies
  listed in `ReverseProxy` are trusted.
- **Health checks:** liveness has no checks; readiness runs `DatabaseHealthCheck` (Infrastructure), tagged `ready`.
  Both are mapped in `Program.cs`, skip HTTPS redirection and rate limiting, and return only a status word.
- **API scopes** (`OpenIddict:ApiScopes`, Infrastructure `OpenIddict/`): seeded as OpenIddict scopes whose resource
  is the API's audience, registered with the server options (so discovery lists them and requests may use them), and
  accepted by client validation (`OidcClientRules`). At token issuance the existing scope-to-resource lookup in
  `OidcAuthorizationService` puts the audiences in `aud`.
- **Container:** `docker/Dockerfile` (multi-stage, `aspnet` runtime image, `app` user, port 8080) and
  `docker-compose.yml` (API, SQL Server, Mailpit) for a local production-like stack; the `Docker` environment adds
  `docker/appsettings.Docker.json`.

The samples in `samples/` sit outside the solution: they are separate applications that only speak OpenID Connect and
JWT to ReusableAuth, as any integrating application would.
