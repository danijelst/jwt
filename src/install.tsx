import { useEffect, useState } from "react";

/** Only Chromium browsers have this event, so the DOM types lack it. */
interface InstallPromptEvent extends Event {
  prompt(): Promise<unknown>;
}

// The event can arrive before the first render, so it is kept outside the component.
let pending: InstallPromptEvent | null = null;
const listeners = new Set<() => void>();

function setPending(event: InstallPromptEvent | null) {
  pending = event;
  listeners.forEach((listener) => listener());
}

/** Makes the page usable offline. The dev server has no service worker. */
export function enableOffline() {
  window.addEventListener("beforeinstallprompt", (event) => {
    event.preventDefault();
    setPending(event as InstallPromptEvent);
  });
  window.addEventListener("appinstalled", () => setPending(null));

  if (import.meta.env.PROD && "serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("./sw.js").catch((error) => console.warn("Offline mode unavailable:", error));
    });
  }
}

/** Appears only while the browser offers installation. */
export function InstallButton() {
  const [event, setEvent] = useState(pending);
  useEffect(() => {
    const update = () => setEvent(pending);
    update();
    listeners.add(update);
    return () => void listeners.delete(update);
  }, []);
  if (!event) return null;

  function install() {
    // Each event works only once. After a refusal the browser sends a new one later.
    void event?.prompt();
    setPending(null);
  }
  return (
    <button className="button" onClick={install}>
      Install app
    </button>
  );
}
