# API documentation

**Status:** Phase 1 provides the infrastructure only. Endpoints are added from Phase 3 onwards.

## Conventions

- Management APIs are versioned under `/api/v1`, with lowercase routes.
- OAuth 2.0 / OpenID Connect protocol endpoints (`/connect/*`, `/.well-known/openid-configuration`) are served by
  OpenIddict and follow the protocol specifications, not the envelope below.
- Swagger UI is available at `/swagger` in Development only.

## Response envelope

Success:

```json
{ "success": true, "message": "Operation completed successfully.", "data": { }, "errors": null }
```

Failure:

```json
{ "success": false, "message": "Validation failed.", "data": null,
  "errors": [ { "field": "email", "message": "A valid email address is required." } ] }
```

See [ARCHITECTURE.md](ARCHITECTURE.md#error-handling-and-response-contract) for the status code mapping.

## Infrastructure endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/health` | none | Returns `Healthy` with 200 when the process is up. |

## Endpoint catalog

*Added per phase.*
