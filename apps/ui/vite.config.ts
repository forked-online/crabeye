import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

// `pnpm dev` proxies the Hub API/WebSockets so the UI can run against a local
// `crabeye-hub serve` on 127.0.0.1:7474 (the hub also serves `dist/` itself).
const HUB = process.env.CRABEYE_HUB ?? "http://127.0.0.1:7474";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // Tauri expects a fixed port and relative asset paths.
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      "/api": HUB,
      "/ws": { target: HUB.replace(/^http/, "ws"), ws: true },
    },
  },
  test: {
    environment: "jsdom",
    globals: true,
    setupFiles: "./src/test/setup.ts",
  },
});
