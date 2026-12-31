import { useState } from "react";

const THEMES = { system: "System theme", light: "Light theme", dark: "Dark theme" };
type Theme = keyof typeof THEMES;

// All pages on danijelst.github.io share one storage, hence the prefix. index.html reads it too.
const KEY = "jwt-debugger-theme";

function readTheme(): Theme {
  // Storage throws when the browser blocks it.
  try {
    const stored = localStorage.getItem(KEY);
    return stored === "light" || stored === "dark" ? stored : "system";
  } catch {
    return "system";
  }
}

function storeTheme(theme: Theme) {
  try {
    if (theme === "system") localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, theme);
  } catch {
    // The choice then lasts until the page is closed.
  }
}

/** Without a choice of light or dark, the styles follow the browser. */
export function applyTheme(theme = readTheme()) {
  if (theme === "system") delete document.documentElement.dataset.theme;
  else document.documentElement.dataset.theme = theme;

  // Colors the browser's own bars to match the page.
  for (const meta of document.querySelectorAll<HTMLMetaElement>("meta[name=theme-color]")) {
    const scheme = meta.dataset.scheme;
    if (theme === "system") meta.media = `(prefers-color-scheme: ${scheme})`;
    else meta.media = scheme === theme ? "all" : "not all";
  }
}

export function ThemeSelect() {
  const [theme, setTheme] = useState(readTheme);

  function change(next: Theme) {
    setTheme(next);
    storeTheme(next);
    applyTheme(next);
  }
  return (
    <select className="button" aria-label="Theme" value={theme} onChange={(event) => change(event.target.value as Theme)}>
      {Object.entries(THEMES).map(([value, label]) => (
        <option key={value} value={value}>
          {label}
        </option>
      ))}
    </select>
  );
}
