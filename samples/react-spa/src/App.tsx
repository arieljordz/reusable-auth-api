import { useEffect, useState } from 'react';
import type { User } from 'oidc-client-ts';
import { apiUrl, userManager } from './auth';

// Completes the sign-in once per page load (React StrictMode runs effects twice in development, and an authorization
// code can only be redeemed once).
let callbackHandled: Promise<User | null> | undefined;

function completeSignIn(): Promise<User | null> {
  if (window.location.pathname !== '/callback') {
    return userManager.getUser();
  }

  callbackHandled ??= userManager.signinRedirectCallback().finally(() => {
    // Drop the code and state from the address bar.
    window.history.replaceState({}, document.title, '/');
  });
  return callbackHandled;
}

/**
 * The user's permissions for this app, from the access token's "permission" claim (a string for one permission, an
 * array for several). They are in the access token, not in the ID token's profile. For showing or hiding UI only.
 */
function permissionsOf(user: User): string[] {
  try {
    const payload = JSON.parse(atob(user.access_token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    return ([] as string[]).concat(payload.permission ?? []);
  } catch {
    return [];
  }
}

export function App() {
  const [user, setUser] = useState<User | null>(null);
  const [error, setError] = useState<string>();
  const [result, setResult] = useState<string>();

  useEffect(() => {
    completeSignIn().then(setUser, (reason: Error) => setError(reason.message));

    // Keep the state current when the access token is renewed or the session ends.
    const onLoaded = (loaded: User) => setUser(loaded);
    const onEnded = () => setUser(null);
    userManager.events.addUserLoaded(onLoaded);
    userManager.events.addUserUnloaded(onEnded);
    userManager.events.addSilentRenewError(onEnded);
    return () => {
      userManager.events.removeUserLoaded(onLoaded);
      userManager.events.removeUserUnloaded(onEnded);
      userManager.events.removeSilentRenewError(onEnded);
    };
  }, []);

  async function callApi(path: string) {
    setResult('Calling…');
    const response = await fetch(`${apiUrl}${path}`, {
      headers: user ? { Authorization: `Bearer ${user.access_token}` } : {},
    }).catch((reason: Error) => {
      setResult(`Request failed: ${reason.message}`);
      return undefined;
    });
    if (response) {
      setResult(`${response.status} ${response.statusText}\n${await response.text()}`);
    }
  }

  return (
    <main style={{ fontFamily: 'system-ui, sans-serif', maxWidth: 720, margin: '2rem auto', lineHeight: 1.5 }}>
      <h1>ReusableAuth React sample</h1>
      {error && <p role="alert">Sign-in failed: {error}</p>}

      {user ? (
        <>
          <p>
            Signed in as <strong>{user.profile.name ?? user.profile.email ?? user.profile.sub}</strong>. Access token
            expires in {user.expires_in} s.
          </p>
          {/* Permissions may be used to show or hide parts of the UI; the API enforces them. */}
          <p>Permissions for this app: {permissionsOf(user).join(', ') || 'none'}</p>
          <button onClick={() => void userManager.signoutRedirect({ id_token_hint: user.id_token })}>Sign out</button>
        </>
      ) : (
        <button onClick={() => void userManager.signinRedirect()}>Sign in with ReusableAuth</button>
      )}

      <h2>Call the sample API ({apiUrl})</h2>
      <button onClick={() => void callApi('/api/public')}>GET /api/public</button>{' '}
      <button onClick={() => void callApi('/api/me')}>GET /api/me</button>{' '}
      <button onClick={() => void callApi('/api/orders')}>GET /api/orders (Orders.View)</button>
      {result && <pre style={{ background: '#f4f4f4', padding: '1rem', whiteSpace: 'pre-wrap' }}>{result}</pre>}
    </main>
  );
}
