# ReusableAuth

A centralized, standards-based authentication and authorization platform (Identity Provider) built on ASP.NET Core 10.
Applications written in any stack (React, Angular, Next.js, ASP.NET Core, Node.js, FastAPI, mobile) integrate with it
through OAuth 2.0 / OpenID Connect instead of rebuilding login, registration, password and token handling each time.

> **Status:** Phases 1 (foundation), 2 (Identity: users, roles, password and lockout policy, role seeding),
> 3 (authentication: registration, login with cookie sessions, email verification, forgot/reset/change password,
> session management), 4 (OpenID Connect with OpenIddict: Authorization Code + PKCE, refresh token rotation with
> reuse detection, client credentials, revocation, introspection, hosted login/consent/logout pages) and
> 5 (roles, permissions, permission-based authorization and the first-administrator bootstrap), 6 (client
> application management API with generated secrets, enable/disable and revocation) and 7 (audit logging, signing key
> rotation, data protection keys in the database, global rate limiting, security headers, maintenance job) are
> complete. Docker and deployment come in Phase 8. See [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md) for the
> endpoints and [CLAUDE.md](CLAUDE.md) section 20 for the phase plan.

## Technology stack

| Concern | Technology |
|---|---|
| Framework | ASP.NET Core 10 (LTS), C# |
| Architecture | Clean Architecture + CQRS (in-house dispatcher) |
| Identity / IdP | ASP.NET Core Identity, OpenIddict 7 (OAuth 2.0 / OpenID Connect) |
| Database | SQL Server, Entity Framework Core 10 |
| Validation | FluentValidation |
| Mapping | Mapster |
| Logging | Serilog |
| API docs | Swagger (Swashbuckle) |
| Tests | xUnit v3, WebApplicationFactory |

## Prerequisites

- .NET SDK 10.0.100 or later (`global.json` allows newer SDKs; projects target `net10.0`, so the .NET 10 runtime is required)
- SQL Server, or SQL Server Express LocalDB for local development
- Docker *(optional, from Phase 8)*

## Solution layout

```text
src/
  ReusableAuth.Domain/          Entities, enums, constants. No dependencies.
  ReusableAuth.Application/     Commands, queries, handlers, validators, DTOs, interfaces.
  ReusableAuth.Infrastructure/  EF Core, Identity, OpenIddict, email, security services.
  ReusableAuth.API/             Controllers, middleware, Swagger, host configuration.
tests/
  ReusableAuth.UnitTests/
  ReusableAuth.IntegrationTests/
docs/                           Architecture, database, API, security and integration docs.
```

Package versions are managed centrally in `Directory.Packages.props`; shared build settings are in `Directory.Build.props`.

## Database configuration

The API reads its connection string from `ConnectionStrings:DefaultConnection`. It refuses to start if the value is empty.

- **Development:** `appsettings.Development.json` points to the local SQL Server Express instance
  `JORDZ-PC\SQLEXPRESS01` (database `ReusableAuth`) with Windows authentication (`Trusted_Connection=True`), so no
  secret is stored. On another machine, change `Server` to your own instance (for example `(localdb)\MSSQLLocalDB`). A
  server that needs a SQL login keeps its credentials out of source control, in user secrets:

  ```powershell
  dotnet user-secrets set "ConnectionStrings:DefaultConnection" "<connection string>" --project src/ReusableAuth.API
  ```

- **Other environments:** set the environment variable `ConnectionStrings__DefaultConnection`, or use a secret manager.
  `appsettings.json` deliberately contains an empty value.

### Other required settings

Outside Development these have no usable defaults and the API refuses to start until they are set:

| Setting | Purpose |
|---|---|
| `Account:EmailVerificationUrl`, `Account:PasswordResetUrl` | Front-end pages that receive `userId` and `token` from email links (absolute HTTPS URLs). |
| `Email:FromAddress`, `Email:Smtp:Host` (plus `Port`, `Security`, `Username`, `Password`) | SMTP delivery. Keep the password in secrets or environment variables. |
| `OpenIddict:Server:SigningCertificates`, `OpenIddict:Server:EncryptionCertificates` | RSA certificates for tokens: PFX `Path` + `Password` (from secrets), or `Thumbprint` in the certificate store. See [docs/SECURITY.md](docs/SECURITY.md#oauth-20--openid-connect) for rotation. |
| `DataProtection:Certificate` | RSA certificate that encrypts the data protection keys stored in the database (PFX `Path` + `Password` from secrets, or `Thumbprint`). See [docs/SECURITY.md](docs/SECURITY.md#data-protection-keys). |
| `OpenIddict:Server:Issuer` | Recommended: the public HTTPS URL of the identity provider. |
| `OpenIddict:Clients:<client-id>` | Client applications to register at startup (type, consent, grant types, exact redirect URIs, scopes). Confidential secrets: `OpenIddict__Clients__<client-id>__ClientSecret`. |
| `Cors:AllowedOrigins` | Extra browser origins allowed to call the token, userinfo and revocation endpoints. The origins of registered public clients' redirect URIs are allowed automatically. |
| `Bootstrap:SuperAdminEmail` | Optional, one-off: see [Creating the first administrator](#creating-the-first-administrator). |

In Development, emails are written as `.eml` files to `src/ReusableAuth.API/App_Data/emails` instead of being sent;
open them to follow verification and reset links. Token signing keys are generated once into
`src/ReusableAuth.API/App_Data/keys` (gitignored; delete the folder to get new keys), data protection keys are stored
unencrypted in the database (a startup warning says so), and two clients are registered:
`swagger-ui` (used by Swagger's **Authorize** button) and `sample-spa` (a public client with consent, redirect
`http://localhost:5173/callback`, for trying a local single-page app).

### Creating the first administrator

No accounts are seeded. Register and verify an account as usual, then set `Bootstrap:SuperAdminEmail` to its email
(user secrets, or the environment variable `Bootstrap__SuperAdminEmail`) and restart the API. While no SuperAdmin
exists, that account becomes SuperAdmin; otherwise the setting does nothing. Remove it afterwards. The SuperAdmin can
then hand out the Admin role and other roles through `/api/v1/roles`.

```powershell
dotnet user-secrets set "Bootstrap:SuperAdminEmail" "you@example.com" --project src/ReusableAuth.API
```

### Trying the OpenID Connect flow in Swagger

1. Register and verify an account (`POST /api/v1/auth/register`, then open the `.eml` file and call
   `POST /api/v1/auth/verify-email` with its `userId` and `token`).
2. Click **Authorize**, choose the `oauth2` scheme, select the scopes and sign in on the hosted login page.
3. Swagger now calls the API with a bearer access token.

### Database tuning

Optional tuning lives in the `Database` section (`CommandTimeoutSeconds`, `MaxRetryCount`, `EnableSensitiveDataLogging`;
the last one only takes effect in Development).

## Migrations

Migrations live in `src/ReusableAuth.Infrastructure/Persistence/Migrations`. In Development the API applies pending
migrations at startup (`Database:ApplyMigrationsOnStartup`); elsewhere, apply them as a deployment step.
`dotnet-ef` is pinned as a local tool:

```powershell
dotnet tool restore
```

```powershell
dotnet ef migrations add <Name> --project src/ReusableAuth.Infrastructure --startup-project src/ReusableAuth.API --output-dir Persistence/Migrations
```

```powershell
dotnet ef database update --project src/ReusableAuth.Infrastructure --startup-project src/ReusableAuth.API
```

## Build, run and test

```powershell
dotnet build ReusableAuth.slnx
```

```powershell
dotnet run --project src/ReusableAuth.API --launch-profile https
```

```powershell
dotnet test --solution ReusableAuth.slnx
```

Tests use Microsoft.Testing.Platform (opted in through `global.json`). Integration tests point at a separate
`ReusableAuth_IntegrationTests` LocalDB database so they never touch development data.

## Endpoints

| URL | Notes |
|---|---|
| `https://localhost:7139/swagger` | Swagger UI. **Development only**; it is not mapped in other environments. |
| `https://localhost:7139/health` | Health check. |
| `/api/v1/...` | Management APIs. |
| `https://localhost:7139/.well-known/openid-configuration` | OpenID Connect discovery; protocol endpoints are under `/connect`. |
| `/account/login` | Hosted login page used by `/connect/authorize`. |

Optional settings with safe defaults: `RateLimiting` (per-endpoint and global per-IP limits), `Maintenance` (hourly
clean-up: audit retention 365 days, ended sessions 30 days, expired tokens) and `DataProtection:KeyLifetime` (90 days).
Audit events can be read at `GET /api/v1/audit-logs` with the `AuditLogs.View` permission.

## Docker and production deployment

Dockerfile, `docker-compose.yml` and production deployment instructions arrive in Phase 8.
