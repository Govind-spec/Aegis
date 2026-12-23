import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "../src/aegis/server/static",
    emptyOutDir: true,
    // The gateway's CSP allows no inline scripts, styles or data: fonts, so keep every asset a file.
    assetsInlineLimit: 0,
    modulePreload: { polyfill: false },
  },
  // `npm run dev` next to a running `aegis demo`. Open the printed link on port 5173.
  server: { proxy: { "/v1": "http://127.0.0.1:8787" } },
});
