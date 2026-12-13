# ReusableAuth

A centralized, standards-based authentication and authorization platform (Identity Provider) built on ASP.NET Core 10.
Applications written in any stack (React, Angular, Next.js, ASP.NET Core, Node.js, FastAPI, mobile) integrate with it
through OAuth 2.0 / OpenID Connect instead of rebuilding login, registration, password and token handling each time.

> **Status:** Phases 1 (foundation), 2 (Identity: users, roles, password and lockout policy, role seeding) and
> 3 (authentication: registration, login with cookie sessions, email verification, forgot/reset/change password,
> session management) are complete. OpenIddict (tokens for client apps), permissions and the admin management APIs
> are not implemented yet. See [docs/API_DOCUMENTATION.md](docs/API_DOCUMENTATION.md) for the endpoints. See [CLAUDE.md](CLAUDE.md) section 20 for the phase plan.

## Technology stack

| Concern | Technology |
|---|---|
| Framework | ASP.NET Core 10 (LTS), C# |
| Architecture | Clean Architecture + CQRS (in-house dispatcher) |
| Identity / IdP | ASP.NET Core Identity, OpenIddict *(Phases 2 and 4)* |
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

- **Development:** `appsettings.Development.json` points to LocalDB (`(localdb)\MSSQLLocalDB`, database `ReusableAuth`)
  with Windows authentication, so no secret is stored. To use another server, keep credentials out of source control
  with user secrets:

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

In Development, emails are written as `.eml` files to `src/ReusableAuth.API/App_Data/emails` instead of being sent;
open them to follow verification and reset links.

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
| `/api/v1/...` | Management APIs (from Phase 3). |
| `/connect/...`, `/.well-known/openid-configuration` | OAuth 2.0 / OIDC endpoints (from Phase 4). |

## Docker and production deployment

Dockerfile, `docker-compose.yml` and production deployment instructions arrive in Phase 8.
