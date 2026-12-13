# Database

SQL Server through Entity Framework Core 10. `ApplicationDbContext` lives in
`src/ReusableAuth.Infrastructure/Persistence/Context`. Entity configurations go in `Persistence/Configurations`
(applied automatically) and migrations in `Persistence/Migrations`.

**Status:** Phase 1 has no tables yet. Phase 2 adds the ASP.NET Core Identity tables, and later phases add the
OpenIddict, permission and audit tables.

## Conventions

- Timestamps are stored in UTC (`DateTimeOffset`, `...AtUtc` names).
- Delete behavior is configured explicitly for every relationship.
- Unique constraints and indexes are declared in entity configurations, not by convention.
- Collection endpoints are paginated.
- Transient SQL errors are retried (`Database:MaxRetryCount`, default 5). Multi-step writes that need a transaction
  must use the execution strategy (`Database.CreateExecutionStrategy().ExecuteAsync(...)`).

## ERD

*Added in Phase 2.*

## Migrations

See the Migrations section of the [README](../README.md#migrations).
