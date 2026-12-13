# Database

SQL Server through Entity Framework Core 10. `ApplicationDbContext`
(`src/ReusableAuth.Infrastructure/Persistence/Context`) derives from
`IdentityDbContext<ApplicationUser, ApplicationRole, Guid>`. Entity configurations live in `Persistence/Configurations`
and are applied automatically; migrations live in `Persistence/Migrations`.

**Current schema:** ASP.NET Core Identity tables (migration `InitialIdentity`) and `UserSessions`
(migration `AddUserSessions`). Later phases add the OpenIddict tables (Phase 4), `Permissions` / `RolePermissions` /
`UserPermissions` (Phase 5) and `AuditLogs` (Phase 7).

## Conventions

- Primary keys are `uniqueidentifier` (`Guid`).
- Timestamps are UTC `datetimeoffset` columns named `...AtUtc`. `CreatedAtUtc` and `UpdatedAtUtc` are set by
  `AuditableEntityInterceptor` for every `IAuditableEntity`; application code never sets them.
- Enums are stored as strings (`AccountStatus` → `Active`, `Disabled`) so values stay readable and reordering is safe.
- Delete behavior is explicit. The Identity child tables cascade from their user or role (see below).
- Unique constraints are enforced in the database, not only in validators.
- Collection endpoints are paginated.
- Transient SQL errors are retried (`Database:MaxRetryCount`, default 5). Multi-step writes that need a transaction
  must run inside `Database.CreateExecutionStrategy().ExecuteAsync(...)`.

## ERD

```mermaid
erDiagram
    AspNetUsers ||--o{ AspNetUserRoles : "has"
    AspNetRoles ||--o{ AspNetUserRoles : "assigned to"
    AspNetUsers ||--o{ AspNetUserClaims : "has"
    AspNetUsers ||--o{ AspNetUserLogins : "has"
    AspNetUsers ||--o{ AspNetUserTokens : "has"
    AspNetRoles ||--o{ AspNetRoleClaims : "has"
    AspNetUsers ||--o{ UserSessions : "signs in with"

    UserSessions {
        uniqueidentifier Id PK
        uniqueidentifier UserId FK
        bit IsPersistent
        datetimeoffset ExpiresAtUtc
        datetimeoffset LastSeenAtUtc
        datetimeoffset RevokedAtUtc
        nvarchar32 RevocationReason
        nvarchar45 IpAddress
        nvarchar512 UserAgent
        nvarchar100 ClientId
        datetimeoffset CreatedAtUtc
        datetimeoffset UpdatedAtUtc
    }

    AspNetUsers {
        uniqueidentifier Id PK
        nvarchar256 UserName
        nvarchar256 NormalizedUserName UK
        nvarchar256 Email
        nvarchar256 NormalizedEmail UK
        bit EmailConfirmed
        nvarchar PasswordHash
        nvarchar SecurityStamp
        nvarchar ConcurrencyStamp
        bit LockoutEnabled
        datetimeoffset LockoutEnd
        int AccessFailedCount
        nvarchar100 FirstName
        nvarchar100 LastName
        nvarchar32 Status
        datetimeoffset LastLoginAtUtc
        datetimeoffset CreatedAtUtc
        datetimeoffset UpdatedAtUtc
    }
    AspNetRoles {
        uniqueidentifier Id PK
        nvarchar256 Name
        nvarchar256 NormalizedName UK
        nvarchar ConcurrencyStamp
        nvarchar256 Description
        bit IsSystemRole
        datetimeoffset CreatedAtUtc
        datetimeoffset UpdatedAtUtc
    }
    AspNetUserRoles {
        uniqueidentifier UserId PK, FK
        uniqueidentifier RoleId PK, FK
    }
    AspNetUserClaims {
        int Id PK
        uniqueidentifier UserId FK
        nvarchar ClaimType
        nvarchar ClaimValue
    }
    AspNetRoleClaims {
        int Id PK
        uniqueidentifier RoleId FK
        nvarchar ClaimType
        nvarchar ClaimValue
    }
    AspNetUserLogins {
        nvarchar LoginProvider PK
        nvarchar ProviderKey PK
        uniqueidentifier UserId FK
    }
    AspNetUserTokens {
        uniqueidentifier UserId PK, FK
        nvarchar LoginProvider PK
        nvarchar Name PK
        nvarchar Value
    }
```

## Tables

| Table | Purpose | Notes |
|---|---|---|
| `AspNetUsers` | User accounts | Custom columns: `FirstName`, `LastName`, `Status`, `LastLoginAtUtc`, `CreatedAtUtc`, `UpdatedAtUtc`. Passwords are stored only as Identity hashes (PBKDF2). |
| `AspNetRoles` | Roles | Custom columns: `Description`, `IsSystemRole`, `CreatedAtUtc`, `UpdatedAtUtc`. |
| `AspNetUserRoles` | User ↔ role assignments | Composite PK `(UserId, RoleId)`. |
| `AspNetUserClaims` | Per-user claims | |
| `AspNetRoleClaims` | Per-role claims | |
| `AspNetUserLogins` | External login links | Reserved for future external providers. |
| `AspNetUserTokens` | Identity-managed tokens | Used by Identity token providers (Phase 3). |
| `UserSessions` | Identity provider sign-in sessions | One row per login. The cookie carries the id (`sid`); every request checks the row is not revoked or expired. `RevocationReason`: `Logout`, `RevokedByUser`, `PasswordChanged`, `PasswordReset`, `AccountDisabled`, `RevokedByAdministrator`. `ClientId` is filled from Phase 4. Expired and revoked rows are kept for now (cleanup job planned with audit logging, Phase 7). |
| `__EFMigrationsHistory` | Applied migrations | Managed by EF Core. |

## Relationships and delete behavior

| Child | Parent | On delete |
|---|---|---|
| `AspNetUserRoles.UserId` | `AspNetUsers` | Cascade |
| `AspNetUserRoles.RoleId` | `AspNetRoles` | Cascade (system roles are protected from deletion in the application) |
| `AspNetUserClaims.UserId` | `AspNetUsers` | Cascade |
| `AspNetUserLogins.UserId` | `AspNetUsers` | Cascade |
| `AspNetUserTokens.UserId` | `AspNetUsers` | Cascade |
| `AspNetRoleClaims.RoleId` | `AspNetRoles` | Cascade |
| `UserSessions.UserId` | `AspNetUsers` | Cascade |

## Indexes

| Index | Table | Columns | Unique | Filter |
|---|---|---|---|---|
| `UserNameIndex` | `AspNetUsers` | `NormalizedUserName` | yes | `IS NOT NULL` |
| `EmailIndex` | `AspNetUsers` | `NormalizedEmail` | **yes** (Identity's default is non-unique) | `IS NOT NULL` |
| `RoleNameIndex` | `AspNetRoles` | `NormalizedName` | yes | `IS NOT NULL` |
| `IX_AspNetUserRoles_RoleId` | `AspNetUserRoles` | `RoleId` | no | |
| `IX_AspNetUserClaims_UserId` | `AspNetUserClaims` | `UserId` | no | |
| `IX_AspNetUserLogins_UserId` | `AspNetUserLogins` | `UserId` | no | |
| `IX_AspNetRoleClaims_RoleId` | `AspNetRoleClaims` | `RoleId` | no | |
| `IX_UserSessions_UserId_Active` | `UserSessions` | `UserId`, `RevokedAtUtc`, `ExpiresAtUtc` | no | |

## Seed data

The four system roles are seeded through the model (`HasData`, `Persistence/Seed/SystemRoleSeed.cs`), so every
environment gets them from the migration itself. Ids are fixed:

| Role | Id |
|---|---|
| SuperAdmin | `0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0001` |
| Admin | `0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002` |
| Manager | `0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0003` |
| User | `0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0004` |

No users are seeded. Bootstrapping the first SuperAdmin account is planned with the role management work (Phase 5).

## Migrations

`dotnet-ef` is pinned as a local tool in `dotnet-tools.json`; run `dotnet tool restore` once after cloning.

```powershell
dotnet ef migrations add <Name> --project src/ReusableAuth.Infrastructure --startup-project src/ReusableAuth.API --output-dir Persistence/Migrations
```

```powershell
dotnet ef database update --project src/ReusableAuth.Infrastructure --startup-project src/ReusableAuth.API
```

In Development, `Database:ApplyMigrationsOnStartup` is `true`, so running the API applies pending migrations. It is
`false` by default elsewhere: production should apply migrations as a deployment step, for example with a migration
bundle (`dotnet ef migrations bundle`), not from every running instance.
