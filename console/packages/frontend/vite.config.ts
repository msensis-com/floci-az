import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";

const usePolling = process.env.VITE_USE_POLLING === "true";

// The path the console is served under, such as `/console` behind a reverse proxy that
// shares one host with the emulator. Assets, routes and the API all hang off it.
const basePath = normalizeBasePath(process.env.FLOCI_UI_BASE_PATH);

export default defineConfig({
  base: basePath,
  plugins: [react()],
  resolve: {
    alias: { "@": path.resolve(__dirname, "./src") },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (!id.includes("node_modules")) return;
          if (/[\\/]react-router/.test(id)) return "react-vendor";
          if (/[\\/]react(-dom)?[\\/]/.test(id)) return "react-vendor";
          if (/[\\/]@tanstack[\\/]/.test(id)) return "query-vendor";
          if (/[\\/]lucide-react[\\/]/.test(id)) return "ui-vendor";
        },
      },
    },
  },
  server: {
    port: 4500,
    host: "0.0.0.0",
    allowedHosts: ["localhost", "127.0.0.1", "floci-ui"],
    watch: {
      usePolling,
    },
    proxy: {
      [`${basePath}api`]: {
        target: process.env.API_TARGET ?? "http://localhost:4501",
        // The API tells a write of the console's own from a write of another
        // origin by the host the request was sent to, so the proxy has to
        // keep the host the browser sent. A console opened by another name,
        // a remote dev box or the name of the compose service, is refused
        // every key write when the proxy names itself instead.
        changeOrigin: false,
      },
    },
  },
});

/** `/console` or `console/` to `/console/`; empty or unset to `/`. */
function normalizeBasePath(value: string | undefined): string {
  const trimmed = (value ?? "").trim().replace(/^\/+|\/+$/g, "");
  return trimmed ? `/${trimmed}/` : "/";
}
