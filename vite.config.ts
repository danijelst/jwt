import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";
import { serviceWorker } from "./pwa.ts";

export default defineConfig({
  // Relative paths, so the page works under /jwt/ just as it does locally under /.
  base: "./",
  plugins: [react(), tailwindcss(), serviceWorker()],
});
