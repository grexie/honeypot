import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  plugins: [react()],
  build: {
    outDir: "dist",
    sourcemap: false,
    target: "es2022",
    rollupOptions: {
      output: {
        manualChunks: {
          vendor: ["react", "react-dom", "lucide-react"],
          crypto: [
            "@scure/bip39",
            "@scure/bip32",
            "@scure/base",
            "@noble/hashes",
            "@noble/curves",
            "@noble/post-quantum",
            "viem",
          ],
        },
      },
    },
  },
});
