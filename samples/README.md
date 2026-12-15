# ReusableAuth samples

Small, separate applications that use ReusableAuth the way your own applications would: through OpenID Connect and
JWT only. They are not part of `ReusableAuth.slnx`.

| Sample | What it shows | Runs on |
|---|---|---|
| [`react-spa`](react-spa) | Sign-in with Authorization Code + PKCE (`oidc-client-ts`), refresh tokens, sign-out, calling an API with the access token | http://localhost:5173 (client `sample-spa`) |
| [`angular-spa`](angular-spa) | The same with `angular-auth-oidc-client` and an HTTP interceptor | http://localhost:4200 (client `sample-angular`) |
| [`dotnet-api`](dotnet-api) | ASP.NET Core API validating access tokens (issuer, audience, RS256, `at+jwt`, lifetime) and a permission policy | http://localhost:5080 |
| [`node-api`](node-api) | The same API in Express with `jose` | http://localhost:5090 |

Both APIs expose `GET /api/public` (anyone), `GET /api/me` (any valid token for the `sample-api` audience) and
`GET /api/orders` (needs the `Orders.View` permission of the calling application).

## Requirements

- ReusableAuth running in Development (`dotnet run --project src/ReusableAuth.API --launch-profile https`), which
  registers the `sample-spa` and `sample-angular` clients and the `sample-api` scope. The Docker Compose setup
  registers them too, at `https://localhost:8443` (change the authority settings below).
- .NET 10 SDK, and Node.js 22.15 or later for the JavaScript samples.
- A trusted development certificate: `dotnet dev-certs https --trust`.

## Run

Each in its own terminal, from the repository root:

```powershell
dotnet run --project samples/dotnet-api
```

```powershell
cd samples/node-api; npm install; npm start
```

```powershell
cd samples/react-spa; npm install; npm run dev
```

```powershell
cd samples/angular-spa; npm install; npm start
```

Open http://localhost:5173 or http://localhost:4200, sign in with a verified account and allow access on the consent
page. `/api/me` answers 200; `/api/orders` answers 403 until the user holds `Orders.View` for that application.

To grant it, as an administrator with a management API token (for example from Swagger's **Authorize** button):

1. `POST /api/v1/permissions` with `{ "clientId": "sample-spa", "name": "Orders.View" }`.
2. `POST /api/v1/users/{userId}/permissions` with `{ "permissionId": "<id from step 1>" }`, or grant it to a role.
3. Sign in to the React app again (or wait for the next token refresh): the token now carries `Orders.View`, and
   `/api/orders` answers 200. The Angular app still gets 403, because the permission belongs to `sample-spa`:
   permissions are per application.

## Settings

| Sample | Identity provider | API URL |
|---|---|---|
| `react-spa` | `VITE_AUTHORITY` in `.env.local` (see `.env.example`) | `VITE_API_URL` |
| `angular-spa` | `src/app/settings.ts` | `src/app/settings.ts` |
| `dotnet-api` | `ReusableAuth:Authority` and `ReusableAuth:Audience` in `appsettings.json` | |
| `node-api` | `AUTHORITY`, `AUDIENCE`, `PORT`, `ALLOWED_ORIGINS` environment variables | |

Point the front ends at the Node API with `VITE_API_URL=http://localhost:5090` or by editing `settings.ts`.

`npm start` in `node-api` passes `--use-system-ca`, so Node trusts the development certificate from the operating
system's store. On older Node versions, export the certificate (`dotnet dev-certs https -ep devcert.pem --format Pem`)
and set `NODE_EXTRA_CA_CERTS` to its path instead.

## What is deliberately left out

These samples keep to what integrating applications must get right. A production front end would also handle loading
and error states, routing guards, and token expiry while the tab is in the background; a production API would add
logging, rate limiting and its own business authorization (whether this user may see this particular order).
