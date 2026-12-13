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

Identity is registered with `AddIdentityCore` (no cookie schemes yet). Sign-in, token providers and the
authentication schemes are added in Phases 3 and 4.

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

## Authentication and authorization flows

*Phase 4 (OpenIddict) and Phase 5 (permissions) fill this in: Authorization Code + PKCE, Client Credentials, the
Refresh Token flow, and the permission authorization handler.*
