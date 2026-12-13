# Security

**Status:** Phase 1 sets up the secure defaults below. Password, token, OAuth/OIDC and client security are
documented as they are built (Phases 2 to 7).

## In place

- **No secrets in source control.** `appsettings.json` has an empty connection string. Development uses LocalDB with
  Windows authentication. Other environments supply `ConnectionStrings__DefaultConnection` via environment variables,
  user secrets or a secret manager. The host refuses to start without it.
- **No internal details in responses.** Unhandled exceptions return a generic 500 message; the exception is only logged
  server-side with the request trace id.
- **Swagger is Development-only.** It is not mapped in other environments (covered by an integration test).
- **HTTPS** redirection everywhere, HSTS outside Development.
- **Sensitive EF Core logging** can only be enabled in Development.

## To be documented

- Password security (Phase 2)
- Token management and signing keys (Phases 4 and 7)
- OAuth 2.0 / OpenID Connect configuration (Phase 4)
- Client security (Phase 6)
- Rate limiting, CORS, cookies, audit logging (Phase 7)
- Deployment security (Phase 8)
