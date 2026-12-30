import "@fontsource-variable/martian-mono/wdth.css";
import "@fontsource-variable/schibsted-grotesk/wght.css";
import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import "./styles.css";

// Rybbit kann kopierten Text mitschreiben. Hier wären das Tokens und Schlüssel,
// deshalb erreicht das Ereignis das Skript nicht. Das Kopieren selbst läuft normal.
for (const type of ["copy", "cut"]) {
  window.addEventListener(type, (event) => event.stopPropagation(), { capture: true });
}

createRoot(document.getElementById("root")!).render(<App />);
