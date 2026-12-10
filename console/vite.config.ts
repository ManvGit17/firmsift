import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Served by FastAPI under /ui (ADR 0012), so assets must resolve under that base. In dev,
// proxy the API calls to a locally running `firmsift api` on :8000.
export default defineConfig({
  base: "/ui/",
  plugins: [react()],
  build: { outDir: "dist", emptyOutDir: true },
  server: {
    proxy: {
      "/jobs": "http://127.0.0.1:8000",
      "/diff": "http://127.0.0.1:8000",
      "/binaries": "http://127.0.0.1:8000",
      "/healthz": "http://127.0.0.1:8000",
    },
  },
});
