import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const backend = process.env.PROMPTWALL_BACKEND ?? "http://localhost:8000";

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: { manualChunks: { motion: ["motion/react"] } },
    },
  },
  server: {
    port: 5173,
    proxy: {
      "/api": backend,
      "/v1": backend,
      "/health": backend,
      "/docs": backend,
      "/openapi.json": backend,
      "/ws": { target: backend.replace(/^http/, "ws"), ws: true },
    },
  },
});
