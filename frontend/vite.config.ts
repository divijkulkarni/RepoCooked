import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const sourceRevision = process.env.REPOCOOKED_SOURCE_REVISION || "";
if (sourceRevision && !/^[0-9a-f]{40}$/.test(sourceRevision)) {
  throw new Error("REPOCOOKED_SOURCE_REVISION must be a full lowercase Git commit ID");
}

export default defineConfig({
  plugins: [react()],
  define: { __SOURCE_REVISION__: JSON.stringify(sourceRevision) },
  server: {
    port: 5173,
    proxy: {
      "/api": {
        target: process.env.CODEGUARD_PROXY || "http://127.0.0.1:8000",
        changeOrigin: true,
      },
    },
  },
});
