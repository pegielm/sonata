import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";

// The API port: 8000 by default; override with SONATA_BACKEND_PORT when 8000 is taken (`sonata --port N
// --frontend` sets it for you).
const backend = `http://localhost:${process.env.SONATA_BACKEND_PORT || 8000}`;

export default defineConfig({
  plugins: [react()],
  test: {
    environment: "jsdom",
    setupFiles: "./src/test/setup.ts",
    exclude: ["**/node_modules/**", "**/dist/**", "**/e2e/**"],
  },
  server: {
    port: 5173,
    proxy: {
      "/api": backend,
      // Sign-in: `sonata --frontend --open` opens http://localhost:5173/auth?code=... - proxied here so the
      // backend's session cookie is set on the dev server's origin. (By hand: open /?token=<token> on the
      // backend port, or /auth?token=<token> on this one.)
      "/auth": backend,
      "/ws": { target: backend, ws: true },
    },
  },
});
