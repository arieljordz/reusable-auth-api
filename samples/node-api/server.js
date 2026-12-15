// A resource API that accepts access tokens issued by ReusableAuth for the "sample-api" scope.
//
//   GET /api/public   anyone
//   GET /api/me       any valid token for this API: who is calling, through which application
//   GET /api/orders   only callers holding the "Orders.View" permission in their token
//
// Settings (environment variables): AUTHORITY (default https://localhost:7139/), AUDIENCE (default sample-api),
// PORT (default 5090), ALLOWED_ORIGINS (comma-separated, default the React and Angular samples).

import cors from 'cors';
import express from 'express';
import { createRemoteJWKSet, jwtVerify } from 'jose';

const authority = process.env.AUTHORITY ?? 'https://localhost:7139/';
const audience = process.env.AUDIENCE ?? 'sample-api';
const port = Number(process.env.PORT ?? 5090);
const allowedOrigins = (process.env.ALLOWED_ORIGINS ?? 'http://localhost:5173,http://localhost:4200').split(',');

// Issuer and key set come from the discovery document. The key set is cached and refetched when a token is signed with
// a key it does not know yet, so signing key rotation needs no restart.
const discovery = await fetch(new URL('.well-known/openid-configuration', authority)).then((response) => {
  if (!response.ok) throw new Error(`Discovery failed: HTTP ${response.status}`);
  return response.json();
});
const keySet = createRemoteJWKSet(new URL(discovery.jwks_uri));

/** Accepts only access tokens from ReusableAuth, for this API, signed with RS256 and not expired. */
async function authenticate(request, response, next) {
  const match = /^Bearer (.+)$/i.exec(request.headers.authorization ?? '');
  if (!match) {
    return response.status(401).set('WWW-Authenticate', 'Bearer').json({ error: 'An access token is required.' });
  }

  try {
    const { payload } = await jwtVerify(match[1], keySet, {
      issuer: discovery.issuer,
      audience,
      algorithms: ['RS256'],
      // OpenIddict marks access tokens with the "at+jwt" type, so ID tokens cannot be replayed as access tokens.
      typ: 'at+jwt',
      clockTolerance: 30,
    });
    request.user = payload;
    return next();
  } catch {
    // The reason (expired, wrong audience, bad signature) is not sent back to the caller.
    return response.status(401).set('WWW-Authenticate', 'Bearer error="invalid_token"').json({ error: 'The access token is invalid.' });
  }
}

/** The "permission" claim is a string for one permission and an array for several. */
function permissionsOf(user) {
  return [].concat(user.permission ?? []);
}

function requirePermission(permission) {
  return (request, response, next) =>
    permissionsOf(request.user).includes(permission)
      ? next()
      : response.status(403).json({ error: `The ${permission} permission is required.` });
}

const app = express();
app.disable('x-powered-by');
app.use(cors({ origin: allowedOrigins, methods: ['GET'], allowedHeaders: ['Authorization'] }));

app.get('/api/public', (_request, response) => response.json({ message: 'Anyone can read this.' }));

app.get('/api/me', authenticate, (request, response) =>
  response.json({
    subject: request.user.sub,
    name: request.user.name ?? null,
    client: request.user.client_id,
    scopes: (request.user.scope ?? '').split(' ').filter(Boolean),
    permissions: permissionsOf(request.user),
  }));

app.get('/api/orders', authenticate, requirePermission('Orders.View'), (_request, response) =>
  response.json([
    { id: 1001, total: 59.9, status: 'Shipped' },
    { id: 1002, total: 12.5, status: 'Processing' },
  ]));

app.listen(port, () => console.log(`Sample API on http://localhost:${port}, accepting tokens from ${discovery.issuer} for "${audience}".`));
