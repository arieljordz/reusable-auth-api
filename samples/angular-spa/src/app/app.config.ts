import { provideHttpClient, withInterceptors } from '@angular/common/http';
import { ApplicationConfig, provideZonelessChangeDetection } from '@angular/core';
import { provideRouter } from '@angular/router';
import { authInterceptor, LogLevel, provideAuth } from 'angular-auth-oidc-client';
import { settings } from './settings';

export const appConfig: ApplicationConfig = {
  providers: [
    provideZonelessChangeDetection(),
    provideRouter([]),
    // Adds "Authorization: Bearer <access token>" to requests for secureRoutes only, never to other hosts.
    provideHttpClient(withInterceptors([authInterceptor()])),
    provideAuth({
      config: {
        // Authorization Code + PKCE for the public "sample-angular" client: no client secret in the browser.
        authority: settings.authority,
        clientId: 'sample-angular',
        redirectUrl: `${window.location.origin}/callback`,
        postLogoutRedirectUri: `${window.location.origin}/`,
        responseType: 'code',
        scope: 'openid profile email offline_access permissions sample-api',
        // Renew the short-lived access token with the refresh token, shortly before it expires.
        silentRenew: true,
        useRefreshToken: true,
        renewTimeBeforeTokenExpiresInSeconds: 30,
        secureRoutes: [settings.apiUrl],
        logLevel: LogLevel.Warn,
      },
    }),
  ],
};
