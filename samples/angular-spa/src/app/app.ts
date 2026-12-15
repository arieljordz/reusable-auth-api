import { HttpClient, HttpErrorResponse } from '@angular/common/http';
import { Component, inject, OnInit, signal } from '@angular/core';
import { OidcSecurityService } from 'angular-auth-oidc-client';
import { settings } from './settings';

@Component({
  selector: 'app-root',
  template: `
    <main style="font-family: system-ui, sans-serif; max-width: 720px; margin: 2rem auto; line-height: 1.5">
      <h1>ReusableAuth Angular sample</h1>

      @if (signedIn()) {
        <p>Signed in as <strong>{{ userName() }}</strong>.</p>
        <!-- Permissions may be used to show or hide parts of the UI; the API enforces them. -->
        <p>Permissions for this app: {{ permissions().join(', ') || 'none' }}</p>
        <button (click)="signOut()">Sign out</button>
      } @else {
        <button (click)="signIn()">Sign in with ReusableAuth</button>
      }

      <h2>Call the sample API ({{ apiUrl }})</h2>
      <p style="display: flex; gap: 0.5rem">
        <button (click)="call('/api/public')">GET /api/public</button>
        <button (click)="call('/api/me')">GET /api/me</button>
        <button (click)="call('/api/orders')">GET /api/orders (Orders.View)</button>
      </p>
      @if (result()) {
        <pre style="background: #f4f4f4; padding: 1rem; white-space: pre-wrap">{{ result() }}</pre>
      }
    </main>
  `,
})
export class App implements OnInit {
  private readonly oidc = inject(OidcSecurityService);
  private readonly http = inject(HttpClient);

  protected readonly apiUrl = settings.apiUrl;
  protected readonly signedIn = signal(false);
  protected readonly userName = signal('');
  protected readonly permissions = signal<string[]>([]);
  protected readonly result = signal('');

  ngOnInit(): void {
    // Completes the sign-in on /callback (redeeming the code with its PKCE verifier) or restores the session.
    this.oidc.checkAuth().subscribe(({ isAuthenticated, userData, accessToken }) => {
      if (window.location.pathname === '/callback') {
        window.history.replaceState({}, document.title, '/');
      }

      this.signedIn.set(isAuthenticated);
      this.userName.set(userData?.name ?? userData?.email ?? userData?.sub ?? '');
      this.permissions.set(isAuthenticated ? permissionsOf(accessToken) : []);
    });
  }

  protected signIn(): void {
    this.oidc.authorize();
  }

  protected signOut(): void {
    this.oidc.logoff().subscribe();
  }

  protected call(path: string): void {
    this.result.set('Calling…');
    this.http.get(`${this.apiUrl}${path}`).subscribe({
      next: (body) => this.result.set(`200 OK\n${JSON.stringify(body, null, 2)}`),
      error: (error: HttpErrorResponse) =>
        this.result.set(`${error.status} ${error.statusText}\n${JSON.stringify(error.error ?? '', null, 2)}`),
    });
  }
}

/** The access token's "permission" claim: a string for one permission and an array for several. */
function permissionsOf(accessToken: string): string[] {
  try {
    const payload = JSON.parse(atob(accessToken.split('.')[1].replace(/-/g, '+').replace(/_/g, '/')));
    return [].concat(payload.permission ?? []);
  } catch {
    return [];
  }
}
