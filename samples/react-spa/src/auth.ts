import { UserManager, WebStorageStateStore } from 'oidc-client-ts';

export const authority: string = import.meta.env.VITE_AUTHORITY ?? 'https://localhost:7139/';
export const apiUrl: string = import.meta.env.VITE_API_URL ?? 'http://localhost:5080';

/**
 * Authorization Code + PKCE (oidc-client-ts does PKCE by default) for the public "sample-spa" client: no client secret
 * in the browser. Tokens live in sessionStorage, so they end with the tab; refresh tokens ("offline_access") renew the
 * short-lived access token without another redirect.
 */
export const userManager = new UserManager({
  authority,
  client_id: 'sample-spa',
  redirect_uri: `${window.location.origin}/callback`,
  post_logout_redirect_uri: `${window.location.origin}/`,
  response_type: 'code',
  scope: 'openid profile email offline_access permissions sample-api',
  userStore: new WebStorageStateStore({ store: window.sessionStorage }),
  automaticSilentRenew: true,
});
