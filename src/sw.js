// Service worker: keeps the built page available without a network.
// pwa.ts replaces __FILES__ and __VERSION__ during the build.
//
// Only the page's own files known at build time are stored. Requests to other
// servers are left alone, and nothing is added to the cache at runtime.
const FILES = __FILES__;
const PREFIX = "jwt-debugger-";
const CACHE = PREFIX + "__VERSION__";
const INDEX = new URL("index.html", self.registration.scope).href;
const NAVIGATION_TIMEOUT = 3000;

self.addEventListener("install", (event) => {
  // The checksums keep old and new files from mixing in the cache right after a
  // deployment. If one doesn't match, the previous version stays active.
  const requests = FILES.map(({ url, integrity }) => new Request(url, { cache: "reload", integrity }));
  event.waitUntil(
    caches
      .open(CACHE)
      .then((cache) => cache.addAll(requests))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) => Promise.all(keys.filter((key) => key.startsWith(PREFIX) && key !== CACHE).map((key) => caches.delete(key))))
      .then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (event) => {
  const { request } = event;
  if (request.method !== "GET" || new URL(request.url).origin !== self.location.origin) return;
  event.respondWith(request.mode === "navigate" ? openPage(request) : loadFile(request));
});

// Online, the newest page always wins. Offline or on a very slow network, the stored one does.
async function openPage(request) {
  const online = fetch(request);
  const timeout = new Promise((_, reject) => setTimeout(reject, NAVIGATION_TIMEOUT));
  try {
    return await Promise.race([online, timeout]);
  } catch {
    return (await fromCache(INDEX)) ?? online;
  }
}

async function loadFile(request) {
  return (await fromCache(request)) ?? fetch(request);
}

async function fromCache(request) {
  const cache = await caches.open(CACHE);
  return cache.match(request);
}
