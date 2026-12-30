import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  // Relative Pfade, damit die Seite unter /jwt/ genauso läuft wie lokal unter /.
  base: "./",
  plugins: [react(), tailwindcss()],
});
