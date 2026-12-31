const RYBBIT = "https://app.rybbit.io/api/track";
const SITE_ID = "a41a37ee4160";

/**
 * Reports one page view to Rybbit. Rybbit's own script would do that too, but any
 * script on this page can read tokens and keys. The query and fragment of the
 * address are left out, because someone could have put a token there.
 */
export function countVisit() {
  if (!import.meta.env.PROD) return;
  const view = {
    type: "pageview",
    site_id: SITE_ID,
    hostname: location.hostname,
    pathname: location.pathname,
    querystring: "",
    page_title: document.title,
    referrer: document.referrer && new URL(document.referrer).origin,
    language: navigator.language,
    screenWidth: screen.width,
    screenHeight: screen.height,
  };
  // Statistics are optional: offline or blocked, the page works the same.
  fetch(RYBBIT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(view),
    credentials: "omit",
    referrerPolicy: "no-referrer",
    keepalive: true,
  }).catch(() => {});
}
