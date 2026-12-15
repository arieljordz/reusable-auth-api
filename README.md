# ReusableAuth

A centralized, standards-based authentication and authorization platform (Identity Provider) built on ASP.NET Core 10.
Applications written in any stack (React, Angular, Next.js, ASP.NET Core, Node.js, FastAPI, mobile) integrate with it
through OAuth 2.0 / OpenID Connect instead of rebuilding login, registration, password and token handling each time.

> **Status:** Phases 1 (foundation), 2 (Identity: users, roles, password and lockout policy, role seeding),
> 3 (authentication: registration, login with cookie sessions, email verification, forgot/reset/change password,
> session management), 4 (OpenID Connect with OpenIddict: Authorization Code + PKCE, refresh token rotation with
> reuse detection, client credentials, revocation, introspection, hosted login/consent/logout pages) and
> 5 (roles, permissions, permission-based authorization and the first-administrator bootstrap), 6 (client
> application management API with generated secrets, enable/disable and revocation), 7 (audit logging, signing key
> rotation, data protection keys in the database, global rate limiting, security headers, maintenance job) and
> 8 (Docker, reverse proxy support, health probes, API scopes for your own APIs, and React, Angular, ASP.NET Core and
> Node.js samples) are complete. See [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md) for the endpoints,
> [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md) to connect an application, and [CLAUDE.md](CLAUDE.md)
> section 20 for the phase plan.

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
- Docker with Compose v2 *(optional)*, to run everything in containers
- Node.js 22.15 or later *(optional)*, for the React, Angular and Node.js samples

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
docker/                         Dockerfile, compose settings and the certificate script.
samples/                        Client apps and APIs that use ReusableAuth (see samples/README.md).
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
| `OpenIddict:ApiScopes:<scope>` | Scopes for your own APIs (`DisplayName`, `Audience`): tokens requested with the scope carry the API's audience. See [docs/INTEGRATION_GUIDE.md](docs/INTEGRATION_GUIDE.md#register-your-api). |
| `ReverseProxy` | Behind a TLS-terminating proxy or load balancer: `Enabled`, plus the proxies' `KnownProxies` (IPs) or `KnownNetworks` (CIDR). See [Production deployment](#production-deployment). |
| `Cors:AllowedOrigins` | Extra browser origins allowed to call the token, userinfo and revocation endpoints. The origins of registered public clients' redirect URIs are allowed automatically. |
| `Bootstrap:SuperAdminEmail` | Optional, one-off: see [Creating the first administrator](#creating-the-first-administrator). |

In Development, emails are written as `.eml` files to `src/ReusableAuth.API/App_Data/emails` instead of being sent;
open them to follow verification and reset links. Token signing keys are generated once into
`src/ReusableAuth.API/App_Data/keys` (gitignored; delete the folder to get new keys), data protection keys are stored
unencrypted in the database (a startup warning says so), the `sample-api` API scope is configured, and three clients
are registered: `swagger-ui` (used by Swagger's **Authorize** button), and `sample-spa` and `sample-angular` (public
clients with consent, redirecting to `http://localhost:5173/callback` and `http://localhost:4200/callback`) for the
[samples](samples/README.md).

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

Migrations live in `src/ReusableAuth.Infrastructure/Persistence/Migrations`. In Development (and in the Docker Compose
setup) the API applies pending migrations at startup (`Database:ApplyMigrationsOnStartup`); in production, apply them
as a deployment step (see [Production deployment](#production-deployment)). `dotnet-ef` is pinned as a local tool:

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
| `/health/live` | Liveness: the process answers. Anonymous, not rate limited, served over plain HTTP too (no HTTPS redirect). |
| `/health/ready` | Readiness: the database answers (`503 Unhealthy` otherwise). Same rules. |
| `/health` | Every check. |
| `/api/v1/...` | Management APIs. |
| `https://localhost:7139/.well-known/openid-configuration` | OpenID Connect discovery; protocol endpoints are under `/connect`. |
| `/account/login` | Hosted login page used by `/connect/authorize`. |

Optional settings with safe defaults: `RateLimiting` (per-endpoint and global per-IP limits), `Maintenance` (hourly
clean-up: audit retention 365 days, ended sessions 30 days, expired tokens) and `DataProtection:KeyLifetime` (90 days).
Audit events can be read at `GET /api/v1/audit-logs` with the `AuditLogs.View` permission.

## Docker

`docker-compose.yml` runs a production-like ReusableAuth on your machine: the API (HTTPS on `https://localhost:8443`),
SQL Server 2022 with a persistent volume, and [Mailpit](https://mailpit.axllent.org/), which catches outgoing email in
a web inbox at `http://localhost:8025`. The API runs in the `Docker` environment: production rules (real certificates,
encrypted data protection keys, no Swagger) with the non-secret settings in `docker/appsettings.Docker.json`, which
also registers the sample clients and the `sample-api` scope.

1. Copy `.env.example` to `.env` (git-ignored) and set `MSSQL_SA_PASSWORD` and `CERT_PASSWORD`.
2. Create the certificates in `docker/certs` (git-ignored). The script exports the ASP.NET Core development certificate
   for HTTPS (run `dotnet dev-certs https --trust` once so browsers trust it) and creates the signing, encryption and
   data protection certificates:

   ```powershell
   ./docker/generate-certificates.ps1 -Password "<CERT_PASSWORD from .env>"
   ```

3. Build and start:

   ```powershell
   docker compose up --build
   ```

Then open `https://localhost:8443/.well-known/openid-configuration`, register through `POST /api/v1/auth/register`, and
find the verification email in Mailpit. `docker compose down` stops everything and keeps the database;
`docker compose down --volumes` deletes it too. SQL Server is reachable from this machine only, at `localhost,14330`.

To build the image alone:

```powershell
docker build -f docker/Dockerfile -t reusableauth-api .
```

The image is a multi-stage build on the official .NET 10 images. It runs as the images' non-root `app` user, listens
on plain HTTP port 8080 inside the container, contains no secrets (`.dockerignore` keeps `.env`, certificates and
`App_Data` out of the build context), and has a `HEALTHCHECK` on `/health/live`. The compose file connects as `sa`
for convenience: do not do that in production.

## Production deployment

ReusableAuth is a stateless web application plus a SQL Server database: every node reads the same tokens, sessions,
audit log and data protection keys from the database, so you can run several instances behind a load balancer.

1. **Database.** Use a managed SQL Server (Azure SQL, Amazon RDS, or your own server with backups and point-in-time
   restore). Create a login for the API with only `db_datareader` and `db_datawriter` on its database; run
   migrations with a separate, more privileged login. Plan backups and test a restore before going live.
2. **Migrations.** Keep `Database:ApplyMigrationsOnStartup` off and apply migrations as a release step, either with a
   self-contained bundle:

   ```powershell
   dotnet ef migrations bundle --project src/ReusableAuth.Infrastructure --startup-project src/ReusableAuth.API --output efbundle.exe
   ```

   ```powershell
   ./efbundle.exe --connection "<migration login connection string>"
   ```

   or with a reviewed SQL script (`dotnet ef migrations script --idempotent`).
3. **Certificates and secrets.** Issue the signing, encryption and data protection certificates from your PKI or
   secret store (Azure Key Vault, AWS Secrets Manager, ...) and provide them as PFX files with passwords from secrets,
   or by thumbprint from the certificate store. Supply the connection string, PFX passwords, SMTP password and client
   secrets as environment variables or from the secret store, never in appsettings or the image.
   [docs/SECURITY.md](docs/SECURITY.md#oauth-20--openid-connect) describes rotation.
4. **Configuration.** Set the settings in [Other required settings](#other-required-settings), in particular
   `OpenIddict:Server:Issuer` (the public HTTPS URL), `Account:*Url` (your front-end pages), SMTP, and the clients and
   API scopes of your applications. Set `ASPNETCORE_ENVIRONMENT=Production` (the image's default).
5. **TLS and the reverse proxy.** Terminate TLS at a reverse proxy or load balancer (or give Kestrel a certificate with
   `ASPNETCORE_HTTPS_PORTS` and `ASPNETCORE_Kestrel__Certificates__Default__*`). Behind a proxy, set
   `ReverseProxy:Enabled=true` and list the proxy addresses in `ReverseProxy:KnownProxies` or
   `ReverseProxy:KnownNetworks`, so client IPs (rate limits, audit log) and the HTTPS scheme (required by OpenIddict)
   come from `X-Forwarded-For` and `X-Forwarded-Proto`. Only listed proxies are trusted; the proxy must overwrite, not
   append to, any `X-Forwarded-*` headers sent by clients. Never expose port 8080 to the internet.
6. **Health probes.** Use `/health/live` for restarts (liveness) and `/health/ready` for routing traffic (readiness).
7. **Logging and monitoring.** Ship the console logs (Serilog) to your log platform and alert on Warning events
   (failed logins, lockouts, token reuse, access denied); see [docs/SECURITY.md](docs/SECURITY.md#audit-logging-and-monitoring).
8. **Before the first production release:** a security review, integration testing with your real clients, signing
   key configuration, backup and restore rehearsal, and a deployment verification run (discovery document, a sign-in,
   a token refresh, health probes).
