import "@fontsource-variable/martian-mono/wdth.css";
import "@fontsource-variable/schibsted-grotesk/wght.css";
import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import { enableOffline } from "./install.tsx";
import "./styles.css";
import { applyTheme } from "./theme.tsx";

// Rybbit can record copied text. Here that would be tokens and keys, so the
// event never reaches the script. Copying itself works as usual.
for (const type of ["copy", "cut"]) {
  window.addEventListener(type, (event) => event.stopPropagation(), { capture: true });
}

applyTheme();
enableOffline();

createRoot(document.getElementById("root")!).render(<App />);
