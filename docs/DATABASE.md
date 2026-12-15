# Database

SQL Server through Entity Framework Core 10. `ApplicationDbContext`
(`src/ReusableAuth.Infrastructure/Persistence/Context`) derives from
`IdentityDbContext<ApplicationUser, ApplicationRole, Guid>`. Entity configurations live in `Persistence/Configurations`
and are applied automatically; migrations live in `Persistence/Migrations`.

**Current schema:** ASP.NET Core Identity tables (migration `InitialIdentity`), `UserSessions`
(migration `AddUserSessions`) and the OpenIddict tables (migration `AddOpenIddict`, Guid keys, mapped by
`modelBuilder.UseOpenIddict<Guid>()`) and `Permissions` / `RolePermissions` / `UserPermissions` (migration
`AddPermissions`), and `AuditLogs` and `DataProtectionKeys` (migration `AddAuditLogsAndDataProtection`).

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
    AspNetRoles ||--o{ RolePermissions : "grants"
    Permissions ||--o{ RolePermissions : "granted through"
    AspNetUsers ||--o{ UserPermissions : "holds directly"
    Permissions ||--o{ UserPermissions : "granted to"

    Permissions {
        uniqueidentifier Id PK
        nvarchar100 ClientId "NULL = platform permission"
        nvarchar128 Name
        nvarchar256 Description
        datetimeoffset CreatedAtUtc
        datetimeoffset UpdatedAtUtc
    }
    RolePermissions {
        uniqueidentifier RoleId PK, FK
        uniqueidentifier PermissionId PK, FK
    }
    UserPermissions {
        uniqueidentifier UserId PK, FK
        uniqueidentifier PermissionId PK, FK
    }
    AuditLogs {
        uniqueidentifier Id PK "time-ordered (v7)"
        datetimeoffset OccurredAtUtc
        nvarchar64 EventType
        bit Succeeded
        uniqueidentifier UserId "no FK"
        uniqueidentifier ActorId "no FK"
        nvarchar100 ClientId
        nvarchar45 IpAddress
        nvarchar256 UserAgent
        nvarchar32 TargetType
        nvarchar128 TargetId
        nvarchar2000 Details "JSON"
    }
    DataProtectionKeys {
        int Id PK
        nvarchar FriendlyName
        nvarchar Xml "encrypted outside Development"
    }
    OpenIddictApplications ||--o{ OpenIddictAuthorizations : "granted"
    OpenIddictApplications ||--o{ OpenIddictTokens : "issued to"
    OpenIddictAuthorizations ||--o{ OpenIddictTokens : "contains"

    OpenIddictApplications {
        uniqueidentifier Id PK
        nvarchar100 ClientId UK
        nvarchar ClientSecret "hashed"
        nvarchar50 ClientType
        nvarchar50 ConsentType
        nvarchar DisplayName
        nvarchar Permissions "JSON"
        nvarchar RedirectUris "JSON"
        nvarchar PostLogoutRedirectUris "JSON"
        nvarchar Requirements "JSON"
    }
    OpenIddictAuthorizations {
        uniqueidentifier Id PK
        uniqueidentifier ApplicationId FK
        nvarchar400 Subject "user id"
        nvarchar50 Status
        nvarchar50 Type "permanent or ad-hoc"
        nvarchar Scopes "JSON"
        datetime2 CreationDate
    }
    OpenIddictScopes {
        uniqueidentifier Id PK
        nvarchar200 Name UK
        nvarchar DisplayName
        nvarchar Resources "JSON"
    }
    OpenIddictTokens {
        uniqueidentifier Id PK
        uniqueidentifier ApplicationId FK
        uniqueidentifier AuthorizationId FK
        nvarchar400 Subject
        nvarchar150 Type
        nvarchar50 Status
        datetime2 CreationDate
        datetime2 ExpirationDate
        datetime2 RedemptionDate
        nvarchar100 ReferenceId UK
    }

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
| `UserSessions` | Identity provider sign-in sessions | One row per login. The cookie carries the id (`sid`); every request checks the row is not revoked or expired. `RevocationReason`: `Logout`, `RevokedByUser`, `PasswordChanged`, `PasswordReset`, `AccountDisabled`, `RevokedByAdministrator`. `ClientId` is reserved and not filled yet: sessions belong to the identity provider, and tokens link to them through the `sid` claim. Rows are deleted by the maintenance job once they ended more than `Maintenance:EndedSessionRetention` ago (30 days by default). |
| `OpenIddictApplications` | Registered client applications | Managed by OpenIddict, also for clients created through the client management API (there is no separate clients table). Secrets are stored hashed; redirect URIs, permissions and requirements as JSON. ReusableAuth keeps its own metadata in the `Properties` JSON: `reusableauth:status` (`Active`/`Disabled`), `reusableauth:managed_by` (`Api`/`Configuration`), `reusableauth:created_at` and `reusableauth:updated_at` (UTC, ISO 8601). Configured clients are created or updated at startup (`Database:SeedOnStartup`). |
| `OpenIddictAuthorizations` | Grants of scopes from a user to a client | `Permanent` rows record consent; `AdHoc` rows group the tokens of one sign-in so reuse detection can revoke them together. |
| `OpenIddictScopes` | Scopes with extra metadata | Seeded at startup: `reusableauth.api`, whose resource `reusableauth-api` becomes the access token audience, plus each scope under `OpenIddict:ApiScopes` with its API's audience (rows for scopes removed from configuration are deleted). Standard OIDC scopes need no row. |
| `OpenIddictTokens` | Issued codes, access and refresh tokens | One row per token (status `valid`, `redeemed`, `revoked`, ...) so revocation and reuse detection work. Access, ID and refresh token rows hold metadata only; authorization code rows also hold the (encrypted, 5-minute) code itself. |
| `Permissions` | Platform and application permissions | `ClientId` NULL: a platform permission guarding the management API (seeded, read-only). Otherwise the client application the permission belongs to; the client id is not a foreign key because OpenIddict owns that table (deleting a client through the API deletes its permissions in the same transaction). |
| `RolePermissions` | Permissions granted to roles | Composite PK `(RoleId, PermissionId)`. |
| `UserPermissions` | Permissions granted to users directly | Composite PK `(UserId, PermissionId)`. Optional; most grants go through roles. |
| `AuditLogs` | Security events (sign-ins, account changes, token reuse, refused access, administrative changes) | Append-only. `UserId` is the account concerned, `ActorId` the signed-in user who acted; neither is a foreign key, so the trail outlives deleted users, roles and clients. `Details` is a small JSON object of non-sensitive values; no passwords, tokens or secrets are ever stored. Deleted after `Maintenance:AuditLogRetention` (365 days by default). See [SECURITY.md](SECURITY.md#audit-logging-and-monitoring). |
| `DataProtectionKeys` | ASP.NET Core Data Protection key ring | Managed by `PersistKeysToDbContext`, shared by every instance. `Xml` is encrypted with `DataProtection:Certificate` outside Development. Never delete rows by hand: cookies and emailed links protected with a removed key stop working. |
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
| `RolePermissions.RoleId` | `AspNetRoles` | Cascade (roles with members cannot be deleted; their grants go with them) |
| `RolePermissions.PermissionId` | `Permissions` | Cascade |
| `UserPermissions.UserId` | `AspNetUsers` | Cascade |
| `UserPermissions.PermissionId` | `Permissions` | Cascade |
| `OpenIddictAuthorizations.ApplicationId` | `OpenIddictApplications` | No action (OpenIddict deletes dependants itself) |
| `OpenIddictTokens.ApplicationId` | `OpenIddictApplications` | No action (as above) |
| `OpenIddictTokens.AuthorizationId` | `OpenIddictAuthorizations` | No action (as above) |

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
| `IX_Permissions_ClientId_Name` | `Permissions` | `ClientId`, `Name` | yes (case-insensitive collation; NULLs compare equal, so platform names are unique too) | none |
| `IX_RolePermissions_PermissionId` | `RolePermissions` | `PermissionId` | no | |
| `IX_UserPermissions_PermissionId` | `UserPermissions` | `PermissionId` | no | |
| `IX_AuditLogs_OccurredAtUtc` | `AuditLogs` | `OccurredAtUtc` | no | |
| `IX_AuditLogs_UserId_OccurredAtUtc` | `AuditLogs` | `UserId`, `OccurredAtUtc` | no | |
| `IX_AuditLogs_ActorId_OccurredAtUtc` | `AuditLogs` | `ActorId`, `OccurredAtUtc` | no | |
| `IX_AuditLogs_EventType_OccurredAtUtc` | `AuditLogs` | `EventType`, `OccurredAtUtc` | no | |
| `IX_OpenIddictApplications_ClientId` | `OpenIddictApplications` | `ClientId` | yes | `IS NOT NULL` |
| `IX_OpenIddictAuthorizations_ApplicationId_Status_Subject_Type` | `OpenIddictAuthorizations` | `ApplicationId`, `Status`, `Subject`, `Type` | no | |
| `IX_OpenIddictScopes_Name` | `OpenIddictScopes` | `Name` | yes | `IS NOT NULL` |
| `IX_OpenIddictTokens_ApplicationId_Status_Subject_Type` | `OpenIddictTokens` | `ApplicationId`, `Status`, `Subject`, `Type` | no | |
| `IX_OpenIddictTokens_AuthorizationId` | `OpenIddictTokens` | `AuthorizationId` | no | |
| `IX_OpenIddictTokens_ReferenceId` | `OpenIddictTokens` | `ReferenceId` | yes | `IS NOT NULL` |

## Seed data

The four system roles are seeded through the model (`HasData`, `Persistence/Seed/SystemRoleSeed.cs`), so every
environment gets them from the migration itself. Ids are fixed:

| Role | Id |
|---|---|
| SuperAdmin | `0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0001` |
| Admin | `0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0002` |
| Manager | `0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0003` |
| User | `0f3b6a51-5d0e-4c55-9a3e-1b7c2a9e0004` |

The fifteen platform permissions (`Persistence/Seed/PlatformPermissionSeed.cs`, ids `6a1c3e7b-2f4d-4b8a-9c11-5e0d7f3a0001`
to `...000f`; migrations `AddPermissions`, `AddClientPermissions` and `AddAuditLogsAndDataProtection`) are seeded the
same way, and granted to the Admin role. SuperAdmin has no rows: it holds every platform
permission implicitly. Adding a platform permission means a constant in `PlatformPermissions`, an entry in the seed
and a migration.

OpenIddict rows come from configuration at every startup rather than from migrations: the `reusableauth.api` scope, the
API scopes under `OpenIddict:ApiScopes` (each with its audience as the scope's resource; scopes no longer configured
are deleted) and the clients under `OpenIddict:Clients`. Phase 8 added API scopes without a schema change.

No users are seeded. To create the first administrator, register and verify an account, then set
`Bootstrap:SuperAdminEmail` to its email and restart: while no SuperAdmin exists, that account gets the role. Remove
the setting afterwards.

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
bundle (`dotnet ef migrations bundle`, see [README.md](../README.md#production-deployment)), not from every running
instance.
