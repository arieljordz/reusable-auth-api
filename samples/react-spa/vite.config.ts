import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Port 5173 matches the redirect URIs registered for the "sample-spa" client.
export default defineConfig({
  plugins: [react()],
  server: { port: 5173, strictPort: true },
});
