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
      "/ws": { target: backend, ws: true },
    },
  },
});
