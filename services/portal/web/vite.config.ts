import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Local development: `npm run dev` proxies the API to a portal container on :8080.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    assetsDir: "assets",
    sourcemap: false,
    target: "es2022",
  },
  server: {
    proxy: {
      "/api": "http://localhost:8080",
      "/config.json": "http://localhost:8080",
    },
  },
});
