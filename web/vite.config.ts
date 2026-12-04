import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The dashboard is served two ways: by `glassjail ui` over loopback, and as
// a single self-contained file written by `glassjail report -html`. So the
// build produces one script and one stylesheet with fixed names, using
// relative paths and no code splitting, which the report can inline.
export default defineConfig({
  plugins: [react()],
  base: "./",
  build: {
    outDir: "../internal/ui/dist",
    emptyOutDir: true,
    cssCodeSplit: false,
    assetsInlineLimit: 0,
    modulePreload: false,
    rollupOptions: {
      output: {
        format: "iife",
        inlineDynamicImports: true,
        entryFileNames: "assets/app.js",
        assetFileNames: "assets/app[extname]",
      },
    },
  },
});
