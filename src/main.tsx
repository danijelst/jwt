import "@fontsource-variable/martian-mono/wdth.css";
import "@fontsource-variable/schibsted-grotesk/wght.css";
import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import { enableOffline } from "./install.tsx";
import { countVisit } from "./visits.ts";
import "./styles.css";
import { applyTheme } from "./theme.tsx";

applyTheme();
enableOffline();

// Another website could show this page in a frame and trick visitors into typing or
// clicking here. GitHub Pages can't send the header that forbids framing.
const framed = window.top !== window.self;
createRoot(document.getElementById("root")!).render(framed ? <Framed /> : <App />);
if (!framed) countVisit();

function Framed() {
  return (
    <p className="p-4">
      JWT Debugger doesn't run inside other pages.{" "}
      <a className="underline" href={location.pathname} target="_blank" rel="noopener">
        Open it in its own tab
      </a>
    </p>
  );
}
