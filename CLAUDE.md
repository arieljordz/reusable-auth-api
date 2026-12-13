# CLAUDE.md
# ReusableAuth – Centralized Authentication & Authorization Platform

## 1. Project Overview

Build a reusable, centralized Authentication and Authorization API using ASP.NET Core 10 LTS.

The goal is to create a standalone Identity Provider that multiple applications can integrate with, regardless of their technology stack.

Supported client applications:
- React.js
- Angular
- Next.js
- ASP.NET Core applications
- Node.js / Express.js
- Python / FastAPI
- Mobile applications (Android and iOS)

The platform should provide centralized user authentication, authorization, role management, permission management, token management, and application registration.

This project must be designed for long-term maintainability, extensibility, scalability, security, and reuse.

### Core Architecture Decisions

| Component | Technology |
|---|---|
| Framework | ASP.NET Core 10 LTS |
| Language | C# |
| Architecture | Clean Architecture |
| Application Pattern | CQRS |
| Identity | ASP.NET Core Identity |
| Identity Provider | OpenIddict |
| Authentication | OAuth 2.0 / OpenID Connect |
| Access Tokens | JWT |
| Database | SQL Server |
| ORM | Entity Framework Core |
| Validation | FluentValidation |
| Object Mapping | Mapster |
| Logging | Serilog |
| API Documentation | Swagger / OpenAPI |
| Unit Testing | xUnit |
| Integration Testing | ASP.NET Core WebApplicationFactory |
| Containerization | Docker |
| Version Control | Git |

Use compatible, stable package versions. Avoid preview packages in production.

---

## 2. Development Principles

Follow these principles throughout development:

1. Follow SOLID principles.
2. Follow Clean Architecture dependency rules.
3. Use asynchronous programming for database and I/O operations.
4. Use dependency injection.
5. Use strongly typed configurations.
6. Use DTOs instead of exposing database entities.
7. Apply validation to all incoming requests.
8. Implement centralized exception handling.
9. Use consistent API response structures.
10. Use cancellation tokens in asynchronous operations.
11. Avoid unnecessary abstractions and overengineering.
12. Write maintainable, readable, and testable code.
13. Never hardcode secrets, passwords, signing keys, or connection strings.
14. Never store passwords or raw refresh tokens in plain text.
15. Never expose internal exceptions or stack traces in production responses.

Before implementing a feature, inspect the existing project structure and reuse existing implementations where appropriate.

Do not unnecessarily rewrite working code.

---

## 3. Solution Structure

Create the following solution structure:

```text
ReusableAuth/
├── src/
│   ├── ReusableAuth.API/
│   │   ├── Controllers/
│   │   ├── Middleware/
│   │   ├── Extensions/
│   │   ├── Filters/
│   │   ├── Configuration/
│   │   ├── Swagger/
│   │   ├── Properties/
│   │   ├── appsettings.json
│   │   ├── appsettings.Development.json
│   │   └── Program.cs
│   ├── ReusableAuth.Application/
│   │   ├── Common/
│   │   │   ├── Behaviors/
│   │   │   ├── Exceptions/
│   │   │   ├── Models/
│   │   │   └── Interfaces/
│   │   ├── Features/
│   │   │   ├── Authentication/
│   │   │   │   ├── Commands/
│   │   │   │   ├── Queries/
│   │   │   │   ├── DTOs/
│   │   │   │   └── Validators/
│   │   │   ├── Users/
│   │   │   ├── Roles/
│   │   │   ├── Permissions/
│   │   │   ├── Clients/
│   │   │   ├── Sessions/
│   │   │   └── AuditLogs/
│   │   ├── DependencyInjection.cs
│   │   └── Mapping/
│   ├── ReusableAuth.Domain/
│   │   ├── Common/
│   │   ├── Entities/
│   │   ├── Enums/
│   │   ├── Constants/
│   │   └── Events/
│   └── ReusableAuth.Infrastructure/
│       ├── Identity/
│       ├── Persistence/
│       │   ├── Context/
│       │   ├── Configurations/
│       │   ├── Migrations/
│       │   └── Seed/
│       ├── OpenIddict/
│       ├── Repositories/
│       ├── Services/
│       ├── Security/
│       ├── Email/
│       ├── Storage/
│       └── DependencyInjection.cs
├── tests/
│   ├── ReusableAuth.UnitTests/
│   └── ReusableAuth.IntegrationTests/
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DATABASE.md
│   ├── API_DOCUMENTATION.md
│   ├── SECURITY.md
│   └── INTEGRATION_GUIDE.md
├── docker/
├── docker-compose.yml
├── .gitignore
├── README.md
└── ReusableAuth.sln
```

You may introduce additional folders when genuinely necessary, but preserve the architectural boundaries.

---

## 4. Clean Architecture Rules

### Domain
- Contains business entities, enums, constants, and domain rules.
- Must not depend on other application layers.
- Must not reference Entity Framework Core, ASP.NET Core, or infrastructure implementations.

### Application
- Contains use cases, commands, queries, DTOs, validators, and interfaces.
- Depends only on Domain and required application abstractions.
- Must not directly depend on Infrastructure implementations.

### Infrastructure
- Implements persistence, Identity, OpenIddict, repositories, email, and security services.
- Implements interfaces defined in Application.
- Contains EF Core configurations and database migrations.

### API
- Contains HTTP endpoints, middleware, authentication configuration, and Swagger.
- Calls Application through dependency injection.
- Must not contain business logic or direct database operations.

Use dependency injection registration methods in each layer.

---

## 5. Authentication Features

### 5.1 User Registration
- Register a new user.
- Validate email uniqueness.
- Validate username uniqueness where applicable.
- Enforce password policies.
- Assign a default role when appropriate.
- Require email verification before granting access to protected application features.
- Prevent public registration from assigning administrative roles.

### 5.2 User Login
- Authenticate using email and password.
- Support account lockout.
- Validate account status.
- Validate email verification.
- Issue authentication through the appropriate OpenID Connect flow.
- Return standardized error responses.
- Avoid revealing whether a specific email address exists.

### 5.3 Token Management
- Issue short-lived access tokens.
- Implement refresh token rotation.
- Revoke refresh tokens.
- Detect refresh token reuse.
- Support token expiration.
- Support logout and session revocation.
- Support signing key rotation.
- Validate token issuer, audience, signature, expiration, and allowed algorithms.

Use OpenIddict for OAuth 2.0 and OpenID Connect token issuance rather than building a custom OAuth implementation.

Persist token and authorization state through OpenIddict's supported storage mechanisms.

### 5.4 Password Management
- Change password.
- Forgot password.
- Reset password.
- Validate password complexity.
- Use single-use password reset tokens.
- Apply token expiration.
- Prevent password reset token reuse.

### 5.5 Email Verification
- Generate verification tokens.
- Send verification emails.
- Verify email addresses.
- Prevent token reuse.
- Implement resend verification functionality with rate limiting.

### 5.6 Account Management
- Get current authenticated user.
- Update user profile.
- Enable and disable accounts.
- Lock and unlock accounts.
- Manage user sessions.
- Revoke user sessions.

---

## 6. Role-Based Access Control (RBAC)

Implement centralized role management.

Initial system roles:
- SuperAdmin
- Admin
- Manager
- User

Requirements:
- Create roles.
- Update roles.
- Delete roles when safe.
- Assign roles to users.
- Remove roles from users.
- Retrieve user roles.
- Retrieve users assigned to a role.
- Prevent unauthorized role assignments.
- Protect system-defined roles from accidental deletion.

Do not automatically grant roles across different applications.

---

## 7. Permission-Based Authorization

Implement permission-based authorization in addition to RBAC.

Example permissions:

```text
Users.View
Users.Create
Users.Update
Users.Delete

Roles.View
Roles.Create
Roles.Update
Roles.Delete

Products.View
Products.Create
Products.Update
Products.Delete

Orders.View
Orders.Create
Orders.Update
Orders.Delete
```

Requirements:
- Create permissions.
- Update permissions.
- Assign permissions to roles.
- Remove permissions from roles.
- Support optional direct user permissions.
- Validate permissions on protected endpoints.
- Implement reusable authorization policies.
- Support application-specific permissions.

Example:

```csharp
[Authorize(Policy = "Users.View")]
[HttpGet]
public async Task<IActionResult> GetUsers()
{
    // Implementation
}
```

Implement a reusable permission authorization handler.

Important:
- Do not trust permissions supplied by the frontend.
- Validate authorization on the backend.
- Consider token claim freshness and revocation.
- Keep business-specific authorization in the consuming application.

---

## 8. OpenID Connect and OAuth 2.0

Use OpenIddict as the authorization server.

Support the following flows:

### Authorization Code Flow with PKCE
For:
- React applications.
- Angular applications.
- Next.js applications.
- Mobile applications.

### Client Credentials Flow
For:
- Trusted machine-to-machine integrations.
- Background services.
- Server-to-server communication.

### Refresh Token Flow
For:
- Maintaining authenticated sessions.
- Issuing new access tokens after expiration.

Do not implement:
- Resource Owner Password Credentials flow.
- Implicit flow.
- Custom password-based OAuth grants.

Use OpenID Connect discovery and standard protocol endpoints.

Configure the appropriate endpoints, including:

```text
/.well-known/openid-configuration
/connect/authorize
/connect/token
/connect/userinfo
/connect/logout
```

The exact enabled endpoints must follow the OpenIddict configuration and supported protocol features.

Implement proper client validation, redirect URI validation, PKCE verification, scopes, consent where applicable, and token revocation.

---

## 9. Application / Client Management

The platform must support multiple applications.

Example:
- ecommerce-app
- inventory-app
- job-tracker
- visitor-management
- gym-management

Each application must have its own client configuration.

Manage:
- Client ID.
- Client type.
- Allowed redirect URIs.
- Allowed post-logout redirect URIs.
- Allowed scopes.
- Allowed grant types.
- Client permissions.
- Client status.

Security requirements:
- Public clients must not contain client secrets.
- Confidential client secrets must be stored securely.
- Never expose confidential credentials to browser applications.
- Validate redirect URIs exactly.
- Restrict client permissions to the minimum required.
- Avoid wildcard redirect URI configurations.

Use OpenIddict's application and authorization management facilities where appropriate. Do not create duplicate application-management mechanisms unnecessarily.

---

## 10. Multi-Tenant Readiness

Initially, implement a centralized identity provider supporting multiple applications.

Prepare the architecture for future multi-tenancy.

Potential future entities:
- Tenants
- UserTenants
- TenantRoles
- TenantSettings

Future requirements:
- Organization registration.
- Organization-specific users.
- Organization-specific roles.
- Tenant isolation.
- Tenant-specific settings.
- Tenant-level authorization.

Do not introduce complicated tenant filtering into the initial implementation unless required by a concrete use case.

Never assume that sharing an identity provider means sharing application business data.

---

## 11. Database Design

Use SQL Server with Entity Framework Core.

Leverage the existing Identity and OpenIddict database models.

Initial business tables:
- AspNetUsers
- AspNetRoles
- AspNetUserRoles
- AspNetUserClaims
- AspNetRoleClaims
- AspNetUserLogins
- AspNetUserTokens
- Permissions
- RolePermissions
- UserPermissions
- Clients (only if additional application metadata is needed)
- AuditLogs
- UserSessions (if required by the session implementation)

OpenIddict persistence tables should be generated through its supported EF Core integration.

Database requirements:
- Use primary keys and foreign keys.
- Add appropriate indexes.
- Configure unique constraints.
- Configure delete behavior explicitly.
- Use UTC for stored timestamps.
- Use transactions for multi-step database operations where necessary.
- Create EF Core migrations.
- Avoid unnecessary database round trips.
- Use pagination for collection endpoints.
- Never expose internal database entities through API responses.

Document the ERD and table relationships in `docs/DATABASE.md`.

---

## 12. API Standards

Use versioned REST endpoints.

Base URL:

```text
/api/v1
```

Authentication:
```http
POST /api/v1/auth/register
POST /api/v1/auth/login
POST /api/v1/auth/logout
POST /api/v1/auth/forgot-password
POST /api/v1/auth/reset-password
POST /api/v1/auth/change-password
POST /api/v1/auth/verify-email
```

User management:
```http
GET    /api/v1/users
GET    /api/v1/users/{id}
GET    /api/v1/users/me
PUT    /api/v1/users/me
PUT    /api/v1/users/{id}/status
```

Role management:
```http
GET    /api/v1/roles
POST   /api/v1/roles
PUT    /api/v1/roles/{id}
DELETE /api/v1/roles/{id}
POST   /api/v1/roles/{id}/users
DELETE /api/v1/roles/{id}/users/{userId}
```

Permission management:
```http
GET    /api/v1/permissions
POST   /api/v1/permissions
POST   /api/v1/roles/{id}/permissions
DELETE /api/v1/roles/{id}/permissions/{permissionId}
```

Client management:
```http
GET    /api/v1/clients
POST   /api/v1/clients
GET    /api/v1/clients/{id}
PUT    /api/v1/clients/{id}
DELETE /api/v1/clients/{id}
```

These custom endpoints are management APIs. Keep protocol endpoints under OpenIddict.

---

## 13. API Response Standards

Use a consistent response format.

Successful response:

```json
{
  "success": true,
  "message": "Operation completed successfully.",
  "data": {},
  "errors": null
}
```

Failed response:

```json
{
  "success": false,
  "message": "Validation failed.",
  "data": null,
  "errors": [
    {
      "field": "email",
      "message": "A valid email address is required."
    }
  ]
}
```

Use appropriate HTTP status codes:
- 200 OK
- 201 Created
- 204 No Content
- 400 Bad Request
- 401 Unauthorized
- 403 Forbidden
- 404 Not Found
- 409 Conflict
- 422 Unprocessable Entity where appropriate
- 429 Too Many Requests
- 500 Internal Server Error

Use ProblemDetails where appropriate, with a consistent API error contract.

Never return internal exception details in production.

---

## 14. Swagger / OpenAPI Configuration

Configure Swagger for development and API integration testing.

Requirements:
- API title and description.
- API version.
- Endpoint documentation.
- Request and response examples.
- JWT bearer security documentation for protected management endpoints.
- OAuth2 Authorization Code + PKCE configuration for testing OpenID Connect flows.
- Authentication scopes.
- XML documentation support.
- Proper authorization indicators on protected endpoints.

Swagger must allow developers to authenticate and test protected endpoints.

Do not expose the production Swagger interface publicly unless explicitly secured.

---

## 15. Security Requirements

Security is a priority.

### Password Security
- Use ASP.NET Core Identity password hashing.
- Configure password complexity.
- Enable account lockout.
- Never log passwords.

### Token Security
- Use asymmetric signing keys.
- Keep private signing keys outside source control.
- Implement key rotation.
- Use short-lived access tokens.
- Implement refresh token rotation and reuse detection.
- Store refresh tokens securely.
- Revoke compromised sessions.

### API Security
- Configure HTTPS.
- Configure strict CORS allowlists.
- Implement rate limiting.
- Validate all request inputs.
- Protect sensitive management endpoints.
- Use least-privilege authorization.
- Validate issuer, audience, signature, and token lifetime.

### Browser Security
- Prefer Authorization Code + PKCE.
- Use secure HttpOnly cookies for browser-based session handling where appropriate.
- Apply appropriate SameSite and CSRF protections.
- Avoid storing long-lived credentials in localStorage.
- Never expose client secrets in frontend code.

### Operational Security
- Use environment variables or a secret manager.
- Configure production secrets independently.
- Implement audit logging.
- Avoid logging access tokens, refresh tokens, passwords, or sensitive personal data.
- Implement security event monitoring.

---

## 16. Logging and Auditing

Use Serilog.

Log important events:
- Successful login.
- Failed login.
- Account lockout.
- Password reset.
- Email verification.
- Token revocation.
- User creation.
- Role assignment.
- Permission changes.
- Client registration.
- Administrative operations.

Audit logs should contain:
- User ID where available.
- Event type.
- Timestamp in UTC.
- Application/client identifier where available.
- IP address where appropriate.
- Success or failure.
- Relevant non-sensitive metadata.

Never store raw passwords, tokens, or secrets in logs.

---

## 17. Testing Requirements

Use xUnit.

### Unit Tests

Test:
- Validators.
- Application handlers.
- Authentication business rules.
- Role management.
- Permission management.
- Authorization handlers.

### Integration Tests

Test:
- User registration.
- Login and authentication.
- Token issuance.
- Refresh token rotation.
- Refresh token reuse detection.
- Token revocation.
- Password reset.
- Email verification.
- Role assignment.
- Permission authorization.
- Client registration.
- Unauthorized requests.
- Forbidden requests.

Include tests for negative and security scenarios.

Use a dedicated test database or suitable isolated database infrastructure.

Do not rely exclusively on EF Core InMemory for testing relational database behavior.

---

## 18. Docker and Deployment

Prepare Docker support.

Required deliverables:
- Dockerfile
- docker-compose.yml
- .dockerignore

Support:
- ASP.NET Core API.
- SQL Server.
- Environment-specific configuration.
- Persistent database storage.
- Health checks.

Prepare the application for deployment to cloud hosting.

Never include real production secrets in Docker Compose files committed to Git.

Provide production deployment instructions in README.md.

---

## 19. Documentation Requirements

Maintain the following documents:

### README.md
Include:
- Project introduction.
- Technology stack.
- Prerequisites.
- Installation instructions.
- Database configuration.
- Migration instructions.
- Running the application.
- Swagger URL.
- Docker instructions.

### docs/ARCHITECTURE.md
Include:
- System architecture.
- Clean Architecture boundaries.
- Dependency flow.
- Authentication flow.
- Authorization flow.

### docs/DATABASE.md
Include:
- ERD.
- Table definitions.
- Relationships.
- Indexes.
- Migration instructions.

### docs/API_DOCUMENTATION.md
Include:
- API endpoint catalog.
- Request examples.
- Response examples.
- Authentication requirements.

### docs/SECURITY.md
Include:
- Password security.
- Token management.
- OAuth2/OpenID Connect configuration.
- Client security.
- Deployment security.

### docs/INTEGRATION_GUIDE.md
Include integration instructions for:
- React.
- Angular.
- ASP.NET Core.
- Node.js / Express.
- FastAPI.
- Mobile applications.

---

## 20. Development Workflow

Follow this implementation sequence.

### Phase 1: Project Foundation
- Create the solution.
- Create all project layers.
- Configure project references.
- Configure dependency injection.
- Configure SQL Server.
- Configure EF Core.
- Configure Swagger.
- Verify that the solution builds.

### Phase 2: Identity Foundation
- Configure ASP.NET Core Identity.
- Create the custom ApplicationUser if required.
- Configure password policies.
- Configure lockout.
- Create initial migrations.
- Seed essential system roles.

### Phase 3: Authentication
- Implement registration.
- Implement login integration.
- Implement email verification.
- Implement forgot password.
- Implement password reset.
- Implement session management.

### Phase 4: OpenIddict
- Configure OpenIddict.
- Configure authorization, token, and userinfo endpoints.
- Configure discovery.
- Implement Authorization Code + PKCE.
- Implement refresh tokens.
- Implement Client Credentials for trusted server-to-server applications.
- Implement token revocation.
- Test interoperability with an external OAuth/OIDC client.

### Phase 5: Authorization
- Implement role management.
- Implement permission management.
- Implement permission authorization handler.
- Implement application-specific authorization.
- Add authorization tests.

### Phase 6: Application Management
- Implement client registration.
- Implement client configuration.
- Configure allowed scopes and redirect URIs.
- Secure administrative management endpoints.

### Phase 7: Security and Auditing
- Implement rate limiting.
- Implement audit logs.
- Configure secure signing keys.
- Implement refresh token reuse detection.
- Review CORS and cookie security.
- Conduct security tests.

### Phase 8: Integration and Deployment
- Create React integration example.
- Create Angular integration example.
- Create .NET API integration example.
- Create Node.js integration example.
- Configure Docker.
- Prepare deployment documentation.

---

## 21. Claude Code Working Instructions

When working on this repository:

1. Read this CLAUDE.md before implementing any feature.
2. Inspect the existing solution and understand its architecture.
3. Identify the current development phase.
4. Check existing code before creating new classes or services.
5. Implement features in small, logical steps.
6. Build the solution after each major implementation.
7. Run relevant tests after changes.
8. Fix compilation errors before proceeding.
9. Update documentation whenever architecture or API behavior changes.
10. Keep package versions compatible with .NET 10.
11. Avoid unnecessary NuGet packages.
12. Never remove existing functionality without explicit approval.
13. Never modify production configuration or secrets without authorization.
14. Never claim a feature is complete without testing it.
15. Report incomplete work and known limitations honestly.

### Before Implementing Each Feature

Provide a brief implementation plan containing:
- Objective.
- Files to create or modify.
- Database changes.
- API changes.
- Security considerations.
- Tests required.

After implementation, provide:
- Summary of changes.
- Files created or modified.
- Database migration requirements.
- Build and test results.
- Remaining tasks.

Do not generate the entire system in one response. Work phase by phase.

Ask for clarification only when a genuinely important architectural decision cannot be resolved safely from the project requirements.

---

## 22. Definition of Done

A feature is complete only when:
- The implementation follows the architecture.
- Input validation is implemented.
- Authorization is enforced where required.
- Database changes are migrated.
- Error handling is consistent.
- Relevant unit tests pass.
- Relevant integration tests pass.
- The solution builds successfully.
- Documentation is updated.

The platform is ready for its first production deployment only after security review, integration testing, signing key configuration, backup and recovery planning, and deployment verification.

---

# Final Project Objective

Build ReusableAuth as a secure, centralized, standards-based Identity Provider that can serve multiple independent applications.

The system should allow developers to integrate authentication without rebuilding registration, login, password management, token handling, and identity management for every application.

Prioritize security, interoperability, maintainability, and extensibility.

**Build a reusable authentication platform, not just another login API.**
